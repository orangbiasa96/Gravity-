import os
import time
import sqlite3
import hashlib
import secrets
import urllib.request
from typing import Optional, Set, List, Dict, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(SCRIPT_DIR, "sinkhole.db")
DEFAULT_TXT_PATH = os.path.join(SCRIPT_DIR, "remote_blocked.txt")


def get_db_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Creates a thread-safe connection to SQLite with WAL and NORMAL sync for high performance."""
    conn = sqlite3.connect(db_path, timeout=20.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    if not salt:
        salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return key.hex(), salt


def parse_blocklist_content(text: str) -> Set[str]:
    domains = set()
    for line in text.splitlines():
        line = line.strip()
        # Skip comments and empty lines
        if not line or line.startswith("#") or line.startswith("!") or line.startswith("["):
            continue

        # Support Adblock rule syntax: ||example.com^
        if line.startswith("||") and line.endswith("^"):
            line = line[2:-1]

        # Support hosts-file format: 0.0.0.0 example.com or 127.0.0.1 example.com
        parts = line.split()
        domain = parts[-1] if len(parts) > 1 else parts[0]

        # Strip protocol prefix if present (e.g. https://)
        if "://" in domain:
            domain = domain.split("://")[-1]

        # Clean trailing paths, ports, and dots
        domain = domain.split("/")[0].split(":")[0].strip().rstrip(".").lower()

        # Filter out standalone IP addresses and localhost
        if domain and domain not in ("0.0.0.0", "127.0.0.1", "::1", "localhost"):
            domains.add(domain)

    return domains


def init_db(db_path: str = DEFAULT_DB_PATH, initial_txt_path: str = DEFAULT_TXT_PATH) -> None:
    conn = get_db_connection(db_path)
    cur = conn.cursor()

    # 1. Users Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    """)

    # 2. Sessions Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL
        );
    """)

    # 3. Custom Blocklist Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS custom_domains (
            domain TEXT PRIMARY KEY,
            notes TEXT DEFAULT '',
            added_at TEXT NOT NULL
        );
    """)

    # 4. Blocklist Sources Table (URLs to fetch from the internet)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS blocklist_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            url TEXT UNIQUE NOT NULL,
            enabled INTEGER DEFAULT 1,
            last_sync TEXT,
            domain_count INTEGER DEFAULT 0
        );
    """)

    # 5. Downloaded Domains Table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS downloaded_domains (
            domain TEXT NOT NULL,
            source_id INTEGER NOT NULL,
            PRIMARY KEY (domain, source_id),
            FOREIGN KEY (source_id) REFERENCES blocklist_sources(id) ON DELETE CASCADE
        );
    """)

    conn.commit()

    # Create default admin user if none exists
    cur.execute("SELECT COUNT(*) FROM users;")
    if cur.fetchone()[0] == 0:
        pw_hash, salt = hash_password("admin123")
        cur.execute(
            "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, datetime('now'));",
            ("admin", pw_hash, salt)
        )
        conn.commit()
        print("[*] Created default admin account: username='admin', password='admin123'")

    # Seed default remote blocklist sources
    default_sources = [
        ("StevenBlack Unified Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        ("AdAway Default Hosts", "https://adaway.org/hosts.txt"),
    ]

    for name, url in default_sources:
        cur.execute("SELECT id FROM blocklist_sources WHERE url = ?;", (url,))
        if not cur.fetchone():
            cur.execute("INSERT INTO blocklist_sources (name, url, enabled) VALUES (?, ?, 1);", (name, url))
    conn.commit()

    # If downloaded_domains is empty, populate from local remote_blocked.txt
    cur.execute("SELECT COUNT(*) FROM downloaded_domains;")
    if cur.fetchone()[0] == 0 and os.path.exists(initial_txt_path):
        cur.execute("SELECT id FROM blocklist_sources WHERE url = ?;", (default_sources[0][1],))
        row = cur.fetchone()
        source_id = row[0] if row else 1

        print(f"[*] Importing initial blocklist from '{os.path.basename(initial_txt_path)}' into SQLite...")
        t0 = time.perf_counter()
        with open(initial_txt_path, "r", encoding="utf-8", errors="ignore") as f:
            domains = parse_blocklist_content(f.read())

        cur.executemany(
            "INSERT OR IGNORE INTO downloaded_domains (domain, source_id) VALUES (?, ?);",
            [(d, source_id) for d in domains]
        )
        cur.execute(
            "UPDATE blocklist_sources SET domain_count = ?, last_sync = datetime('now') WHERE id = ?;",
            (len(domains), source_id)
        )
        conn.commit()
        elapsed = (time.perf_counter() - t0) * 1000
        print(f"[*] Imported {len(domains):,} domains into database in {elapsed:.1f}ms")

    conn.close()


def verify_user(username: str, password: str, db_path: str = DEFAULT_DB_PATH) -> bool:
    """Verifies username and password against the database."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT password_hash, salt FROM users WHERE username = ?;", (username,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return False
    pw_hash, salt = row["password_hash"], row["salt"]
    computed_hash, _ = hash_password(password, salt)
    return secrets.compare_digest(pw_hash, computed_hash)


def create_session(username: str, max_age_seconds: int = 86400 * 7, db_path: str = DEFAULT_DB_PATH) -> str:
    """Creates and persists a session token for an authenticated user."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    expires_at = now + max_age_seconds

    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?);",
        (token, username, now, expires_at)
    )
    # Cleanup expired sessions periodically
    cur.execute("DELETE FROM sessions WHERE expires_at < ?;", (now,))
    conn.commit()
    conn.close()
    return token


def validate_session(token: str, db_path: str = DEFAULT_DB_PATH) -> Optional[str]:
    """Validates a session token. Returns username if valid, None otherwise."""
    if not token:
        return None
    now = time.time()
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT username, expires_at FROM sessions WHERE token = ?;", (token,))
    row = cur.fetchone()
    conn.close()
    if row and row["expires_at"] > now:
        return row["username"]
    return None


def delete_session(token: str, db_path: str = DEFAULT_DB_PATH) -> None:
    """Revokes a session token on logout."""
    if not token:
        return
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("DELETE FROM sessions WHERE token = ?;", (token,))
    conn.commit()
    conn.close()


def change_password(username: str, new_password: str, db_path: str = DEFAULT_DB_PATH) -> bool:
    """Updates password for a user."""
    if not new_password or len(new_password) < 4:
        return False
    pw_hash, salt = hash_password(new_password)
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("UPDATE users SET password_hash = ?, salt = ? WHERE username = ?;", (pw_hash, salt, username))
    conn.commit()
    conn.close()
    return True


def get_custom_domains(search: str = "", db_path: str = DEFAULT_DB_PATH) -> List[Dict]:
    """Returns custom blocked domains, optionally filtered by a search query."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    if search:
        cur.execute(
            "SELECT domain, notes, added_at FROM custom_domains WHERE domain LIKE ? ORDER BY added_at DESC;",
            (f"%{search.lower()}%",)
        )
    else:
        cur.execute("SELECT domain, notes, added_at FROM custom_domains ORDER BY added_at DESC;")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def add_custom_domain(domain: str, notes: str = "", db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Normalizes and adds a domain to the custom blocklist."""
    d = domain.strip().rstrip(".").lower()
    if "://" in d:
        d = d.split("://")[-1]
    d = d.split("/")[0].split(":")[0].strip()

    if not d or "." not in d or len(d) < 3:
        return False, f"Invalid domain name: '{domain}'"

    conn = get_db_connection(db_path)
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO custom_domains (domain, notes, added_at) VALUES (?, ?, datetime('now'));",
            (d, notes.strip())
        )
        conn.commit()
        conn.close()
        return True, f"Domain '{d}' added to custom blocklist."
    except sqlite3.IntegrityError:
        conn.close()
        return False, f"Domain '{d}' is already in the custom blocklist."


def remove_custom_domain(domain: str, db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Removes a domain from the custom blocklist."""
    d = domain.strip().rstrip(".").lower()
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("DELETE FROM custom_domains WHERE domain = ?;", (d,))
    affected = cur.rowcount
    conn.commit()
    conn.close()
    if affected > 0:
        return True, f"Domain '{d}' removed from custom blocklist."
    return False, f"Domain '{d}' not found in custom blocklist."


def clear_custom_domains(db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Removes all domains from the custom blocklist."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("DELETE FROM custom_domains;")
    count = cur.rowcount
    conn.commit()
    conn.close()
    return True, f"Removed all {count:,} custom blocked domains."


def get_sources(db_path: str = DEFAULT_DB_PATH) -> List[Dict]:
    """Returns all blocklist sources and their sync stats."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT id, name, url, enabled, last_sync, domain_count FROM blocklist_sources ORDER BY id ASC;")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def add_source(name: str, url: str, db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Adds a new remote blocklist source URL."""
    name = name.strip()
    url = url.strip()
    if not name or not url.startswith(("http://", "https://")):
        return False, "Invalid source name or URL (must start with http:// or https://)"

    conn = get_db_connection(db_path)
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO blocklist_sources (name, url, enabled) VALUES (?, ?, 1);", (name, url))
        conn.commit()
        conn.close()
        return True, f"Added blocklist source '{name}'."
    except sqlite3.IntegrityError:
        conn.close()
        return False, f"A source with URL '{url}' already exists."


def delete_source(source_id: int, db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Deletes a source and all associated downloaded domains."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("DELETE FROM downloaded_domains WHERE source_id = ?;", (source_id,))
    cur.execute("DELETE FROM blocklist_sources WHERE id = ?;", (source_id,))
    affected = cur.rowcount
    conn.commit()
    conn.close()
    if affected > 0:
        return True, f"Source #{source_id} and its downloaded domains were deleted."
    return False, f"Source #{source_id} not found."


def toggle_source(source_id: int, enabled: bool, db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str]:
    """Enables or disables a blocklist source."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("UPDATE blocklist_sources SET enabled = ? WHERE id = ?;", (1 if enabled else 0, source_id))
    affected = cur.rowcount
    conn.commit()
    conn.close()
    status_str = "enabled" if enabled else "disabled"
    if affected > 0:
        return True, f"Source #{source_id} is now {status_str}."
    return False, f"Source #{source_id} not found."


def sync_source(source_id: int, db_path: str = DEFAULT_DB_PATH) -> Tuple[bool, str, int]:
    """
    Downloads the blocklist from the internet for a given source, parses it,
    and replaces the downloaded domains in the database.
    """
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT id, name, url, enabled FROM blocklist_sources WHERE id = ?;", (source_id,))
    source = cur.fetchone()
    if not source:
        conn.close()
        return False, f"Source #{source_id} not found.", 0

    url = source["url"]
    name = source["name"]

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DNSadsblocker/1.0"}
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            content = resp.read().decode("utf-8", errors="ignore")

        domains = parse_blocklist_content(content)
        if not domains:
            conn.close()
            return False, f"Downloaded '{name}' but found 0 valid domains.", 0

        # Replace domains for this source in a clean transaction
        cur.execute("DELETE FROM downloaded_domains WHERE source_id = ?;", (source_id,))
        cur.executemany(
            "INSERT OR IGNORE INTO downloaded_domains (domain, source_id) VALUES (?, ?);",
            [(d, source_id) for d in domains]
        )
        cur.execute(
            "UPDATE blocklist_sources SET domain_count = ?, last_sync = datetime('now') WHERE id = ?;",
            (len(domains), source_id)
        )
        conn.commit()
        conn.close()
        return True, f"Synced '{name}': {len(domains):,} domains saved.", len(domains)

    except Exception as e:
        conn.close()
        return False, f"Failed to download '{name}' ({url}): {e}", 0


def sync_all_enabled_sources(db_path: str = DEFAULT_DB_PATH) -> Dict:
    """Syncs all enabled remote blocklists from the internet."""
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM blocklist_sources WHERE enabled = 1;")
    sources = [dict(r) for r in cur.fetchall()]
    conn.close()

    results = []
    total_domains = 0
    for s in sources:
        success, msg, count = sync_source(s["id"], db_path)
        results.append({"id": s["id"], "name": s["name"], "success": success, "message": msg, "count": count})
        if success:
            total_domains += count

    return {
        "success": True,
        "synced_sources": results,
        "total_domains_saved": total_domains
    }

def get_active_blocklist_set(db_path: str = DEFAULT_DB_PATH) -> Set[str]:
    conn = get_db_connection(db_path)
    cur = conn.cursor()

    # Query union of custom domains + enabled remote sources
    cur.execute("""
        SELECT domain FROM custom_domains
        UNION
        SELECT d.domain FROM downloaded_domains d
        JOIN blocklist_sources s ON d.source_id = s.id
        WHERE s.enabled = 1;
    """)

    active_domains = {row[0] for row in cur.fetchall()}
    conn.close()
    return active_domains


def get_blocklist_counts(db_path: str = DEFAULT_DB_PATH) -> Dict[str, int]:
    conn = get_db_connection(db_path)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM custom_domains;")
    custom_count = cur.fetchone()[0]

    cur.execute("SELECT COUNT(DISTINCT domain) FROM downloaded_domains d JOIN blocklist_sources s ON d.source_id = s.id WHERE s.enabled = 1;")
    downloaded_active_count = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM blocklist_sources WHERE enabled = 1;")
    enabled_sources_count = cur.fetchone()[0]

    conn.close()
    return {
        "custom_count": custom_count,
        "downloaded_active_count": downloaded_active_count,
        "enabled_sources_count": enabled_sources_count,
        "total_active_count": custom_count + downloaded_active_count
    }
