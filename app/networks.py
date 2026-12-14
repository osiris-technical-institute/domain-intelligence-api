"""Who runs an IP address: the network (autonomous system) that announces it on the internet.

13.111.67.8 -> AS14340, "Salesforce.com, Inc.". This is the network the address is routed
through: usually the hosting, cloud or CDN company, which is not always the company that owns
the domain. It is not a location.

Data: iptoasn.com's ip2asn-combined.tsv.gz (public domain, PDDL 1.0), built into a small SQLite
file by `python3 -m app.networks update` and read locally, so a lookup makes no outside call.
Run the update daily (it only downloads when the file has changed). Without the file every
function here is a no-op and responses simply carry no network fields.

Response fields (R4):
  DNS:        "networks": {"<A/AAAA address>": {"asn": int, "as_name": str, "network": str}}
  Subdomains: each `live` entry gets "asn", "as_name", "network" (null when the entry's `ip`
              is a CNAME target rather than an address, or the address isn't announced).
"""
import gzip
import ipaddress
import logging
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

log = logging.getLogger("domain-intel.networks")

DB_PATH = os.environ.get("IP2ASN_DB") or str(Path(__file__).resolve().parent.parent / "data" / "ip2asn.db")
SOURCE_URL = os.environ.get("IP2ASN_URL", "https://iptoasn.com/data/ip2asn-combined.tsv.gz")
RECHECK_SECONDS = 60          # how often a worker checks whether the file was replaced
_CACHE_MAX = 50000

_con = None
_con_mtime = None
_checked_at = 0.0
_cache: dict = {}

_HANDLE = re.compile(r"[A-Z0-9][A-Z0-9._-]*")


def split_description(desc: str) -> tuple:
    """("AMAZON-02 - Amazon.com, Inc.") -> ("AMAZON-02", "Amazon.com, Inc."). Also handles
    "HETZNER-AS Hetzner Online GmbH" and a bare "GOOGLE". Falls back to the handle when the
    name part is an address line (some registries put one there)."""
    desc = (desc or "").strip()
    handle, sep, org = desc.partition(" - ")
    if not sep:
        first, _, rest = desc.partition(" ")
        if rest and (_HANDLE.fullmatch(first) or re.search(r"-ASN?\d*$", first, re.I)):
            handle, org = first, rest
        else:
            handle, org = desc, ""
    handle, org = handle.strip(), org.strip().rstrip(",")
    if not org or re.match(r"(No\.|\d)", org):
        org = handle
    return handle, org


def _key(ip: str) -> bytes:
    """16-byte sort key: IPv6 as is, IPv4 as an IPv4-mapped IPv6 address."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return b"\x00" * 10 + b"\xff\xff" + a.packed
    return a.packed


def _db():
    """Read-only connection to the current file, reopened when the file is replaced."""
    global _con, _con_mtime, _checked_at
    now = time.monotonic()
    if _con is not None and now - _checked_at < RECHECK_SECONDS:
        return _con
    _checked_at = now
    try:
        mtime = os.stat(DB_PATH).st_mtime
    except OSError:
        if _con is not None:
            _con.close()
        _con, _con_mtime = None, None
        return None
    if _con is None or mtime != _con_mtime:
        try:
            con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, check_same_thread=False)
            con.execute("SELECT 1 FROM ranges LIMIT 1")
        except sqlite3.Error as e:
            log.warning("ip2asn_open_failed path=%s err=%s", DB_PATH, e)
            return _con
        if _con is not None:
            _con.close()
        _con, _con_mtime = con, mtime
        _cache.clear()
    return _con


def available() -> bool:
    return _db() is not None


def lookup(ip: str):
    """{"asn", "as_name", "network"} for an IP address, or None (not an address, not announced,
    or no data file)."""
    if not isinstance(ip, str):
        return None
    con = _db()
    if con is None:
        return None
    if ip in _cache:
        return _cache[ip]
    try:
        k = _key(ip)
    except ValueError:
        return None
    out = None
    try:
        row = con.execute(
            "SELECT r.end, n.asn, n.as_name, n.org FROM ranges r JOIN names n ON n.id = r.name_id "
            "WHERE r.start <= ? ORDER BY r.start DESC LIMIT 1", (k,)).fetchone()
        if row and row[0] >= k:
            out = {"asn": row[1], "as_name": row[2], "network": row[3]}
    except sqlite3.Error as e:
        log.warning("ip2asn_lookup_failed ip=%s err=%s", ip, e)
        return None
    if len(_cache) >= _CACHE_MAX:
        _cache.clear()
    _cache[ip] = out
    return out


def annotate_dns(dns):
    """Copy of a DNS result with "networks" for its A/AAAA addresses (only with a data file)."""
    if not isinstance(dns, dict) or "error" in dns or not available():
        return dns
    nets = {}
    for rtype in ("A", "AAAA"):
        for ip in dns.get(rtype) or []:
            info = lookup(ip)
            if info:
                nets[ip] = info
    return {**dns, "networks": nets}


def annotate_subdomains(subs):
    """Copy of a subdomain result whose `live` entries carry asn / as_name / network."""
    if not isinstance(subs, dict) or "error" in subs or not subs.get("live") or not available():
        return subs
    live = []
    for h in subs.get("live") or []:
        if isinstance(h, dict):
            info = lookup(h.get("ip")) or {}
            h = {**h, "asn": info.get("asn"), "as_name": info.get("as_name"), "network": info.get("network")}
        live.append(h)
    return {**subs, "live": live}


def networks_of(dns) -> list:
    """Distinct network names behind a DNS result's A/AAAA addresses, most addresses first."""
    nets = (dns or {}).get("networks") if isinstance(dns, dict) else None
    if not isinstance(nets, dict):
        return []
    count: dict = {}
    for info in nets.values():
        if isinstance(info, dict) and info.get("network"):
            count[info["network"]] = count.get(info["network"], 0) + 1
    return sorted(count, key=lambda k: (-count[k], k))


# ---------- building the data file ----------

def build(src_gz: str, db_path: str = DB_PATH) -> int:
    """Build the SQLite file from ip2asn-combined.tsv.gz next to db_path, then swap it in."""
    tmp = db_path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    names: dict = {}
    rows = []
    with gzip.open(src_gz, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5 or not p[2].isdigit() or p[2] == "0":
                continue
            try:
                start, end = _key(p[0]), _key(p[1])
            except ValueError:
                continue
            nk = (int(p[2]), p[4])
            nid = names.get(nk)
            if nid is None:
                nid = names[nk] = len(names) + 1
            rows.append((start, end, nid))
    if len(rows) < 100000:
        raise RuntimeError(f"only {len(rows)} ranges in {src_gz}; refusing to replace the data file")
    rows.sort()
    con = sqlite3.connect(tmp)
    con.executescript(
        "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
        "CREATE TABLE names (id INTEGER PRIMARY KEY, asn INTEGER NOT NULL, as_name TEXT, org TEXT);"
        "CREATE TABLE ranges (start BLOB PRIMARY KEY, end BLOB NOT NULL, name_id INTEGER NOT NULL) WITHOUT ROWID;"
        "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);")
    con.executemany("INSERT INTO names VALUES (?, ?, ?, ?)",
                    [(nid, asn, *split_description(desc)) for (asn, desc), nid in names.items()])
    con.executemany("INSERT OR REPLACE INTO ranges VALUES (?, ?, ?)", rows)
    con.executemany("INSERT INTO meta VALUES (?, ?)", [
        ("source", SOURCE_URL), ("built_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        ("source_mtime", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.stat(src_gz).st_mtime))),
        ("ranges", str(len(rows))), ("networks", str(len(names)))])
    con.commit()
    con.close()
    os.chmod(tmp, 0o644)
    os.replace(tmp, db_path)
    return len(rows)


def update(db_path: str = DB_PATH) -> str:
    """Download the source if it changed since the last download, and rebuild."""
    import httpx  # only needed here
    gz = db_path + ".src.gz"
    headers = {"User-Agent": "domain-intel ip2asn update (+https://github.com/osiris-technical-institute/domain-intelligence-api)"}
    if os.path.exists(gz) and os.path.exists(db_path):
        headers["If-Modified-Since"] = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(os.stat(gz).st_mtime))
    with httpx.Client(timeout=httpx.Timeout(120.0, connect=10.0), follow_redirects=True) as c:
        r = c.get(SOURCE_URL, headers=headers)
    if r.status_code == 304:
        return "unchanged"
    r.raise_for_status()
    tmp = gz + ".part"
    with open(tmp, "wb") as f:
        f.write(r.content)
    lm = r.headers.get("last-modified")
    if lm:
        try:
            from email.utils import parsedate_to_datetime
            t = parsedate_to_datetime(lm).timestamp()
            os.utime(tmp, (t, t))
        except Exception:
            pass
    n = build(tmp, db_path)
    os.replace(tmp, gz)
    return f"rebuilt: {n} ranges"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "update":
        print(update())
    elif cmd == "build" and len(sys.argv) > 2:
        print(f"built: {build(sys.argv[2])} ranges")
    elif cmd == "lookup" and len(sys.argv) > 2:
        for ip in sys.argv[2:]:
            print(ip, lookup(ip))
    else:
        print("usage: python3 -m app.networks update | build <ip2asn-combined.tsv.gz> | lookup <ip>...")
        sys.exit(2)
