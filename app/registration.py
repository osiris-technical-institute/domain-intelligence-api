"""Is a domain registered? Decided from the WHOIS/RDAP result plus DNS.

Says False only when both agree: the registry has no record of the name (an authoritative
RDAP 404 or a port-43 "no match", with no rate limit or timeout in the way) AND the name has
no DNS records of any kind. Says True when WHOIS returned a record or the name has DNS.
Everything else is None (unknown): rate-limited or silent registries, and hostnames below a
registrable domain (typo.stripe.com), which can't be "unregistered" on their own.

registrable() also decides which domain a hostname's WHOIS data and inherited DMARC policy come
from (R4). It uses the ICANN section of the Public Suffix List when the file is on the system
(/usr/share/publicsuffix/public_suffix_list.dat, Debian/Ubuntu package "publicsuffix", or the path
in PSL_FILE), and the short list below otherwise.
"""
import os
import re

# Two-part public suffixes, the fallback when the Public Suffix List file isn't available. A name
# under a suffix that isn't listed simply gets no verdict, so a gap here can never produce a false
# "not registered".
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "ac.uk", "gov.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
    "co.za", "org.za", "net.za", "gov.za",
    "com.br", "net.br", "org.br", "com.mx", "org.mx", "com.ar", "com.co", "com.pe", "com.uy",
    "com.tr", "com.sg", "com.my", "com.hk", "com.tw", "com.cn", "net.cn", "org.cn",
    "co.jp", "ne.jp", "or.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in", "firm.in",
    "co.il", "org.il", "com.ua", "co.id", "or.id", "com.ph", "com.vn", "com.pk", "com.ng",
    "co.ke", "com.eg", "com.sa", "co.th", "in.th", "com.pl", "com.es", "com.pt", "co.at",
    "com.gr", "com.ro", "com.cy", "com.mt", "co.hu",
}

DNS_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CAA", "SOA")
# Attempt notes from whois_lookup that mean "the registry answered: no such domain".
_NOT_FOUND = re.compile(r"direct status 404|no-match|no match|not found", re.I)
# Notes that mean "we couldn't get an answer" - any of these makes the result unknown.
_UNSURE = re.compile(r"429|status 5\d\d|timeout|timed out|no response|refused|unreachable|"
                     r"error|exception|ssl|connect", re.I)
# Neutral notes: this path doesn't exist for the TLD, so it says nothing either way. rdap.org is
# only a redirector, so nothing it reports (a 404, a 429, a timeout) is authoritative: the
# registry's own RDAP server and port-43 WHOIS are asked directly after it.
_NEUTRAL = re.compile(r"^rdap\.org:|tld not in registry|no hardcoded entry|rdap\.org status 404|no server", re.I)
_FREE = {"free", "available", "not registered", "no match"}


_PSL_PATHS = (os.environ.get("PSL_FILE"), "/usr/share/publicsuffix/public_suffix_list.dat")
_psl = None   # (normal, wildcard, exception) rule sets; False when no list could be read


def _load_psl():
    """Read the ICANN section of the Public Suffix List once (private suffixes such as github.io
    are left out: the registry for them is the ICANN one, here .io)."""
    global _psl
    if _psl is not None:
        return _psl
    for path in _PSL_PATHS:
        if not path:
            continue
        try:
            normal, wild, exc = set(), set(), set()
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("// ===END ICANN DOMAINS==="):
                        break
                    if not line or line.startswith("//"):
                        continue
                    rule = line.split()[0].lower()
                    target = normal
                    if rule.startswith("!"):
                        target, rule = exc, rule[1:]
                    elif rule.startswith("*."):
                        target, rule = wild, rule[2:]
                    if not rule.isascii():
                        try:
                            rule = rule.encode("idna").decode("ascii")
                        except Exception:
                            continue
                    target.add(rule)
            if len(normal) > 1000:
                _psl = (normal, wild, exc)
                return _psl
        except OSError:
            continue
    _psl = False
    return _psl


def _suffix_labels(labels: list, rules) -> int:
    """How many trailing labels form the public suffix (PSL algorithm: exception rules win,
    otherwise the longest matching rule, otherwise the TLD)."""
    normal, wild, exc = rules
    n, best = len(labels), 1
    for i in range(n):
        cand = ".".join(labels[i:])
        k = n - i
        if cand in exc:
            return k - 1
        if k > best and (cand in normal or (i + 1 < n and ".".join(labels[i + 1:]) in wild)):
            best = k
    return best


def registrable(domain: str) -> str:
    """The registered (registrable) domain a name belongs to: mcmap.chase.com -> chase.com,
    a.b.example.co.uk -> example.co.uk. A registrable domain returns itself."""
    labels = domain.split(".")
    rules = _load_psl()
    if rules:
        k = _suffix_labels(labels, rules)
        return ".".join(labels[-(k + 1):]) if len(labels) > k else domain
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def dns_empty(dns) -> bool:
    """True if a DNS result is well-formed and holds no records at all."""
    if not isinstance(dns, dict) or "error" in dns:
        return False
    return all(not dns.get(t) for t in DNS_TYPES)


def _dns_any(dns) -> bool:
    return isinstance(dns, dict) and "error" not in dns and any(dns.get(t) for t in DNS_TYPES)


def _whois_free(whois) -> bool:
    status = whois.get("status") or []
    if isinstance(status, str):
        status = [status]
    return any(str(s).strip().lower() in _FREE for s in status)


def _whois_not_found(whois) -> bool:
    attempts = [str(a) for a in (whois.get("attempts") or [])]
    if not attempts:
        return False
    found_404 = False
    for a in attempts:
        if _NEUTRAL.search(a):
            continue
        if _NOT_FOUND.search(a) and not re.search(r"429|status 5\d\d|timeout|no response", a, re.I):
            found_404 = True
            continue
        if _UNSURE.search(a):
            return False
        return False   # an attempt note we don't recognise: don't guess
    return found_404


def status(domain: str, dns, whois):
    """True / False / None. See the module docstring."""
    if registrable(domain) != domain:
        return None
    if isinstance(whois, dict) and "error" not in whois and not _whois_free(whois):
        return True
    if _dns_any(dns):
        return True
    if not dns_empty(dns) or not isinstance(whois, dict):
        return None
    if "error" not in whois:          # a record that says the name is free (e.g. DENIC "free")
        return False if _whois_free(whois) else None
    return False if _whois_not_found(whois) else None


def note(domain: str) -> str:
    return (f"{domain} is not registered: the registry has no record of it and it has no DNS "
            "records. It may be available to register.")


def skipped_subdomains() -> dict:
    """Subdomain result for a name that isn't registered (the search is skipped)."""
    return {"count": 0, "live_count": 0, "returned": 0, "subdomains": [], "live": [], "pools": [],
            "sources_used": ["skipped: domain is not registered"]}


def parent_note(domain: str, whois=None) -> str:
    """Note for a hostname below a registered domain. WHOIS for a hostname returns the registered
    domain's record (R4); this says so, or that it couldn't be fetched."""
    parent = registrable(domain)
    if isinstance(whois, dict) and "error" not in whois:
        return (f"{domain} is a hostname under {parent}. Hostnames have no registration of their own: "
                f"the WHOIS data is {parent}'s.")
    return (f"{domain} is a hostname under {parent}. Hostnames have no registration of their own, "
            f"and {parent}'s registration data couldn't be fetched right now.")


def notes(domain: str, registered, whois) -> dict:
    """The `note` field for a response, if any: not registered, or a hostname below a registered domain."""
    if registered is False:
        return {"note": note(domain)}
    if registered is None and registrable(domain) != domain:
        return {"note": parent_note(domain, whois)}
    return {}


def tidy_whois(whois):
    """Plain wording for a not-registered domain instead of "all sources failed" (attempts are kept)."""
    if isinstance(whois, dict) and "error" in whois:
        return {**whois, "error": "not registered: the registry has no record of this domain"}
    return whois


def tidy_ssl(ssl):
    if isinstance(ssl, dict) and "error" in ssl:
        return {**ssl, "error": "no DNS records: this name doesn't resolve, so there is no certificate to read"}
    return ssl
