import os
import sys
import time
import socket
import threading
import collections
from dnslib import DNSRecord, RR, A, AAAA, QTYPE, RCODE
from dnslib.server import DNSServer, DNSLogger, BaseResolver
import database as db
 

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


UPSTREAM_DNS = [
    "1.1.1.1",  # Cloudflare 
    "8.8.8.8",  # Google
    "9.9.9.9",  # Quad9 
]
UPSTREAM_PORT = 53
UPSTREAM_TIMEOUT = 2.0  
UPSTREAM_STRATEGY = "round-robin"

# Local DNS Listener Configuration
LISTEN_ADDR = "0.0.0.0"  
LISTEN_PORT = 53     


# ==========================================
# MULTI-UPSTREAM BLOCKLIST RESOLVER
# ==========================================

class MultiUpstreamBlocklistResolver(BaseResolver):
    def __init__(self, upstream_hosts, upstream_port=53, blocklist=None,
                 timeout=2.0, strategy="round-robin", on_query=None):
        if isinstance(upstream_hosts, str):
            upstream_hosts = [upstream_hosts]
        self.upstream_hosts = upstream_hosts
        self.upstream_port = upstream_port
        self.timeout = timeout
        self.blocklist = set(blocklist) if blocklist is not None else set()
        self.strategy = strategy
        self.on_query = on_query
        self._lock = threading.Lock()
        self._rr_counter = 0

    def is_blocked(self, qname):
        domain = str(qname).rstrip(".").lower()
        parts = domain.split(".")
        for i in range(len(parts)):
            subdomain = ".".join(parts[i:])
            if subdomain in self.blocklist:
                return True
        return False

    def _get_upstream_order(self):
        if self.strategy == "round-robin" and len(self.upstream_hosts) > 1:
            with self._lock:
                idx = self._rr_counter % len(self.upstream_hosts)
                self._rr_counter += 1
            return self.upstream_hosts[idx:] + self.upstream_hosts[:idx]
        return list(self.upstream_hosts)

    def resolve(self, request, handler):
        qname = request.q.qname
        qtype = request.q.qtype
        qtype_str = QTYPE.get(qtype, str(qtype))

        # Check Sinkhole / Blocklist
        if self.is_blocked(qname):
            reply = request.reply()
            if qtype == QTYPE.A:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
            elif qtype == QTYPE.AAAA:
                # Return :: (IPv6 unspecified) so IPv6 clients don't bypass
                reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))
            print(f"[BLOCKED] {qname} ({qtype_str})")
            if self.on_query:
                self.on_query(str(qname), qtype_str, "BLOCKED", "0.0.0.0")
            return reply

        # Forward allowed queries across upstream servers
        is_tcp = getattr(handler, "protocol", "udp") == "tcp"
        ordered_upstreams = self._get_upstream_order()

        for upstream in ordered_upstreams:
            try:
                raw_response = request.send(
                    upstream,
                    self.upstream_port,
                    tcp=is_tcp,
                    timeout=self.timeout
                )
                reply = DNSRecord.parse(raw_response) 
                #if self.on_query:
                #    self.on_query(str(qname), qtype_str, "ALLOWED", upstream)
                return reply
            except (socket.timeout, OSError) as e:
                print(f"[RETRY] Upstream {upstream} failed for {qname}: {e}. Trying next...")
                continue

        # If all upstream DNS servers failed, respond with SERVFAIL
        print(f"[ERROR] All upstream DNS servers failed for {qname}")
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        if self.on_query:
            self.on_query(str(qname), qtype_str, "FAILED", "All upstreams failed")
        return reply


# ==========================================
# DNS SINKHOLE SERVICE MANAGER (DATABASE INTEGRATED)
# ==========================================

class DNSSinkholeManager:
    """
    Thread-safe controller for the DNS server lifecycle, SQLite database integration,
    and live query monitoring.
    """

    def __init__(
        self,
        upstream_hosts=None,
        upstream_port=UPSTREAM_PORT,
        upstream_timeout=UPSTREAM_TIMEOUT,
        upstream_strategy=UPSTREAM_STRATEGY,
        listen_addr=LISTEN_ADDR,
        listen_port=LISTEN_PORT,
    ):
        self.upstream_hosts = upstream_hosts or list(UPSTREAM_DNS)
        self.upstream_port = upstream_port
        self.upstream_timeout = upstream_timeout
        self.upstream_strategy = upstream_strategy
        self.listen_addr = listen_addr
        self.listen_port = listen_port

        self.server = None
        self.resolver = None
        self.running = False
        self.start_time = None
        self.last_error = None
        self.lock = threading.Lock()

        self.stats = {
            "total": 0,
            "blocked": 0,
            "allowed": 0,
        }
        self.logs = collections.deque(maxlen=100)

        # 1. Initialize SQLite Database (creates tables & seeds default data)
        db.init_db()

        # 2. Load active blocklist from Database (Custom + Downloaded Domains)
        t0 = time.perf_counter()
        self.blocklist_set = db.get_active_blocklist_set()
        elapsed = (time.perf_counter() - t0) * 1000
        
        # 3. Initialize Resolver instance
        self.resolver = MultiUpstreamBlocklistResolver(
            upstream_hosts=self.upstream_hosts,
            upstream_port=self.upstream_port,
            blocklist=self.blocklist_set,
            timeout=self.upstream_timeout,
            strategy=self.upstream_strategy,
            on_query=self.record_query,
        )

    def is_blocked(self, domain: str) -> bool:
        """Checks if domain or any of its parents is blocked."""
        if self.resolver:
            return self.resolver.is_blocked(domain)
        return str(domain).rstrip(".").lower() in self.blocklist_set

    @staticmethod
    def _format_uptime(seconds):
        if not seconds:
            return "0s"
        hrs, rem = divmod(seconds, 3600)
        mins, secs = divmod(rem, 60)
        if hrs > 0:
            return f"{hrs}h {mins}m {secs}s"
        elif mins > 0:
            return f"{mins}m {secs}s"
        return f"{secs}s"

    def record_query(self, domain, qtype, status, detail=""):
        with self.lock:
            self.stats["total"] += 1
            if status == "BLOCKED":
                self.stats["blocked"] += 1
            elif status == "ALLOWED":
                self.stats["allowed"] += 1

            self.logs.appendleft({
                "time": time.strftime("%H:%M:%S"),
                "domain": str(domain).rstrip("."),
                "qtype": qtype,
                "status": status,
                "detail": detail
            })

    def start(self):
        with self.lock:
            if self.running:
                return True, "DNS server is already running."

            self.last_error = None
            try:
                if self.resolver is None:
                    self.resolver = MultiUpstreamBlocklistResolver(
                        upstream_hosts=self.upstream_hosts,
                        upstream_port=self.upstream_port,
                        blocklist=self.blocklist_set,
                        timeout=self.upstream_timeout,
                        strategy=self.upstream_strategy,
                        on_query=self.record_query,
                    )
                else:
                    self.resolver.blocklist = self.blocklist_set

                logger = DNSLogger(logf=lambda s: None)
                self.server = DNSServer(
                    self.resolver,
                    port=self.listen_port,
                    address=self.listen_addr,
                    logger=logger,
                )
                self.server.start_thread()
                self.running = True
                self.start_time = time.time()
                return True, f"DNS server started on {self.listen_addr}:{self.listen_port}"
            except PermissionError:
                err = f"Permission denied on port {self.listen_port}. Please run as Administrator."
                self.last_error = err
                self.running = False
                return False, err
            except OSError as e:
                err = f"Cannot bind to port {self.listen_port}: {e}. Another DNS server may be running."
                self.last_error = err
                self.running = False
                return False, err
            except Exception as e:
                err = f"Failed to start DNS server: {e}"
                self.last_error = err
                self.running = False
                return False, err

    def stop(self):
        with self.lock:
            if not self.running:
                return True, "DNS server is already stopped."
            try:
                if self.server:
                    self.server.stop()
                    try:
                        self.server.server.server_close()
                    except Exception:
                        pass
                    self.server = None
                self.running = False
                self.start_time = None
                return True, "DNS server stopped successfully."
            except Exception as e:
                return False, f"Error stopping DNS server: {e}"

    def reload_blocklist(self):
        """Refreshes the in-memory blocklist set directly from the SQLite database."""
        with self.lock:
            self.blocklist_set = db.get_active_blocklist_set()
            if self.resolver:
                self.resolver.blocklist = self.blocklist_set
            return True, f"Reloaded {len(self.blocklist_set):,} active domains from database."

    def add_custom_domain(self, domain: str, notes: str = ""):
        """Adds a custom domain to the database and dynamically updates the active blocklist."""
        success, msg = db.add_custom_domain(domain, notes)
        if success:
            with self.lock:
                d = domain.strip().rstrip(".").lower()
                self.blocklist_set.add(d)
                if self.resolver:
                    self.resolver.blocklist.add(d)
        return success, msg

    def remove_custom_domain(self, domain: str):
        """Removes a custom domain from database and updates active blocklist."""
        success, msg = db.remove_custom_domain(domain)
        if success:
            self.reload_blocklist()
        return success, msg

    def clear_logs(self):
        with self.lock:
            self.logs.clear()
            return True, "Query logs cleared."

    def get_status(self):
        with self.lock:
            uptime = int(time.time() - self.start_time) if (self.running and self.start_time) else 0
            total = self.stats["total"]
            blocked = self.stats["blocked"]
            ratio = f"{(blocked / total * 100):.1f}%" if total > 0 else "0.0%"

            counts = db.get_blocklist_counts()

            return {
                "running": self.running,
                "last_error": self.last_error,
                "uptime_seconds": uptime,
                "uptime_formatted": self._format_uptime(uptime),
                "listen_addr": self.listen_addr,
                "listen_port": self.listen_port,
                "upstreams": self.upstream_hosts,
                "strategy": self.upstream_strategy,
                "blocked_domains_count": len(self.blocklist_set),
                "custom_domains_count": counts["custom_count"],
                "downloaded_domains_count": counts["downloaded_active_count"],
                "enabled_sources_count": counts["enabled_sources_count"],
                "stats": {
                    "total": total,
                    "blocked": blocked,
                    "allowed": self.stats["allowed"],
                    "block_ratio": ratio,
                },
                "recent_logs": list(self.logs),
            }


# ==========================================
# CLI RUNNER ENTRY POINT
# ==========================================

if __name__ == "__main__":
    print("=" * 60)
    print(" DNS Sinkhole & Multi-Upstream Proxy (CLI Mode)")
    print("=" * 60)

    manager = DNSSinkholeManager()
    success, msg = manager.start()

    if not success:
        print(f"\n[!] {msg}")
        sys.exit(1)

    print(f"{msg}")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping DNS server...")
        manager.stop()