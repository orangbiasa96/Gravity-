import time
from dnslib import DNSRecord, RR, A, AAAA, QTYPE
from dnslib.server import DNSServer, DNSLogger
from dnslib.proxy import ProxyResolver

# Domains to block (include trailing dot or normalize in code)
BLOCKLIST = {
    "://example.com",
    "tracker.example.net",
    "doubleclick.net",
    "www.detik.com",
    "detik.com",
    "amazon.com",
    "www.amazon.com",
    "reddit.com",
}

UPSTREAM_DNS    = "1.1.1.1"       # Replace with your router/network DNS IP
UPSTREAM_PORT   = 53
LISTEN_ADDR     = "0.0.0.0"       # Listen on all interfaces (use "127.0.0.1" for local only)
LISTEN_PORT     = 53              # Requires root/Administrator privileges


class BlocklistProxyResolver(ProxyResolver):
    def __init__(self, upstream_host, upstream_port, blocklist):
        super().__init__(upstream_host, upstream_port, timeout=5)
        # Normalize blocklist entries without trailing dots
        self.blocklist = {d.rstrip(".").lower() for d in blocklist}

    def is_blocked(self, qname):
        domain = str(qname).rstrip(".").lower()
        # Match exact domain or any subdomain (e.g., sub.doubleclick.net)
        return any(
            domain == blocked or domain.endswith("." + blocked)
            for blocked in self.blocklist
        )

    def resolve(self, request, handler):
        qname = request.q.qname
        qtype = request.q.qtype

        if self.is_blocked(qname):
            reply = request.reply()
            if qtype == QTYPE.A:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
            elif qtype == QTYPE.AAAA:
                # Return :: (IPv6 unspecified) so IPv6 clients don't bypass the block
                reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))
            print(f"[BLOCKED] {qname} ({QTYPE[qtype]})")
            return reply

        # Forward everything else to your network DNS server
        # print(f"[ALLOWED] {qname} ({QTYPE[qtype]}) -> {self.address}")
        return super().resolve(request, handler)


logger = DNSLogger(prefix=False)

# Optional: custom log function to control exactly what's printed
def minimal_log(s):
    # Example: only log the question and status
    parts = s.split(" / ")
    if len(parts) >= 20:
        print(f"Query: {parts[0]} -> {parts[1]}")

logger = DNSLogger(prefix=False, logf=minimal_log)



if __name__ == "__main__":
    resolver = BlocklistProxyResolver(UPSTREAM_DNS, UPSTREAM_PORT, BLOCKLIST)
    server = DNSServer(resolver, port=LISTEN_PORT, address=LISTEN_ADDR, logger=logger)
    server.start_thread()

    print(f"DNS Sinkhole running on {LISTEN_ADDR}:{LISTEN_PORT} -> Upstream {UPSTREAM_DNS}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping DNS server...")
        server.stop()