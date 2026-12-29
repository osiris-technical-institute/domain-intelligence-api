"""RDAP/WHOIS lookup with multi-source fallback chain.

Chain (per request, first success wins):
  1. IANA RDAP bootstrap registry -> the TLD's own RDAP server
  2. Hardcoded fallback endpoints  for 23 common TLDs (direct RDAP), when
                                  different from the bootstrap's (e.g. .ch, .li)
  3. rdap.org universal redirect  only when the IANA bootstrap can't be loaded
                                  (it redirects from the same bootstrap data)
  4. Port-43 socket WHOIS         for legacy/ccTLDs without RDAP, plus
                                  IANA referral lookup for unknown TLDs

Pacing (2026-12-18): registries limit how often one IP may ask (AFNIC restricts
IPs that query too often). So each lookup asks a registry once, at most
HOST_MAX_CONCURRENT requests per host run at a time (per worker), starts are
spaced HOST_MIN_INTERVAL apart, and a host that answers 429/5xx, times out or
won't connect is skipped for HOST_COOLDOWN seconds (port 43 is tried instead).
The chain stops at WHOIS_BUDGET, under the 8 s the caller allows (timeouts.py),
and a failed lookup is logged with its domain. IANA bootstrap is cached 24h.

Coverage (2026-12-18, R15): registries that refuse our server are not asked on
port 43 (_PORT43_UNUSABLE: .es, .gr, .hu; .ch, .li, .info, .app and .dev answer
over RDAP), and rdap.org is asked only when the IANA bootstrap can't be loaded
(it redirects from the same data, so it can only 404 for TLDs not in it). A short
"daily limit" or "not permitted" answer is a refusal, not "no such domain": the
host cools for LIMIT_COOLDOWN. The parser reads block layouts (.edu, .je/.gg,
.eu, .it, .nl, .uk, .tr) and JPRS "[Key] value" lines (.jp, asked for English).
Registrant and contact blocks are skipped: no contact data is returned.

.nl (2026-12-29, R38): the registry's servers answered "ratelimit exceeded" to our
IPv6 address from the first request and normally to our IPv4 address, so they are
always asked over IPv4 (_IPV4_ONLY_HOSTS). They also take about one request a second
from an address, RDAP and port 43 counted together, so every process shares one queue
for them in Redis (_SHARED_LANE, SHARED_LANE_GAP seconds apart).
"""
from datetime import datetime, timedelta, timezone
import asyncio
import time
import logging
import os
import random
import re
import socket
import urllib.parse
from typing import Optional

import httpx

from app.cache import get_client
from app.registration import registrable

log = logging.getLogger("domain-intel.whois")

RDAP_ORG_TIMEOUT     = 4.0
IANA_BOOTSTRAP_TIMEOUT = 3.0
IANA_BOOTSTRAP_CACHE_TTL = 86400
DIRECT_RDAP_TIMEOUT  = 4.0
PORT43_CONNECT_TIMEOUT = 3.0
PORT43_READ_TIMEOUT  = 5.0
PORT43_MAX_BYTES     = 65536

WHOIS_BUDGET        = float(os.environ.get("WHOIS_BUDGET", "7.5"))      # timeouts.py cuts at 8.0
HOST_MAX_CONCURRENT = int(os.environ.get("WHOIS_HOST_MAX_CONCURRENT", "2"))
HOST_MIN_INTERVAL   = float(os.environ.get("WHOIS_HOST_MIN_INTERVAL", "0.3"))
HOST_COOLDOWN       = float(os.environ.get("WHOIS_HOST_COOLDOWN", "30"))
LIMIT_COOLDOWN      = float(os.environ.get("WHOIS_LIMIT_COOLDOWN", "3600"))   # "daily limit reached" etc.
SHARED_LANE_GAP     = float(os.environ.get("WHOIS_SHARED_LANE_GAP", "1.2"))

_inflight: dict = {}         # host -> requests running now (this worker)
_next_start: dict = {}       # host -> monotonic time the next request may start
_cool_until: dict = {}       # host -> monotonic time it may be asked again
_THROTTLE = re.compile(r"status (?:429|5\d\d)\b|Timeout|ConnectError|RemoteProtocolError|no response")

_IPV4_ONLY_HOSTS = {"rdap.sidn.nl", "whois.domain-registry.nl"}   # .nl, see the module docstring
_SHARED_LANE = {"rdap.sidn.nl": "sidn", "whois.domain-registry.nl": "sidn"}   # host -> queue shared by all processes


def _host_of(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or url


def _cooling(host: str) -> bool:
    return _cool_until.get(host, 0.0) > time.monotonic()


def _cool(host: str, why: str, seconds: Optional[float] = None) -> None:
    if seconds is None:
        # A shared-lane registry that says "too fast" answers again a second or two later.
        too_fast = host in _SHARED_LANE and ("429" in why or "refused" in why)
        seconds = 3.0 if too_fast else HOST_COOLDOWN
    if not _cooling(host):
        log.warning("whois_host_cooldown host=%s seconds=%s why=%s", host, seconds, why[:120])
    _cool_until[host] = max(_cool_until.get(host, 0.0), time.monotonic() + seconds)


async def _shared_slot(lane: str, left) -> bool:
    """Wait for this lane's next start, one per SHARED_LANE_GAP across every process. False if the
    budget would run out first. If Redis can't be reached the lookup goes ahead."""
    while True:
        try:
            if await get_client().set(f"whois:lane:{lane}", "1", px=int(SHARED_LANE_GAP * 1000), nx=True):
                return True
        except Exception as exc:
            log.warning("whois_lane_failed lane=%s err=%s", lane, type(exc).__name__)
            return True
        if left() < 1.0:
            return False
        await asyncio.sleep(random.uniform(0.04, 0.1))


async def _take(host: str, left) -> bool:
    """Wait for a free slot for *host* (concurrency cap and start spacing). False if the budget
    would run out first. No lock is held while waiting, so a cancelled lookup leaks nothing."""
    if host in _SHARED_LANE and not await _shared_slot(_SHARED_LANE[host], left):
        return False
    while True:
        now = time.monotonic()
        wait = _next_start.get(host, 0.0) - now
        if _inflight.get(host, 0) < HOST_MAX_CONCURRENT and wait <= 0:
            _inflight[host] = _inflight.get(host, 0) + 1
            _next_start[host] = now + HOST_MIN_INTERVAL
            return True
        if left() < 1.0:
            return False
        await asyncio.sleep(min(0.05, wait) if wait > 0 else 0.05)


def _give(host: str) -> None:
    _inflight[host] = max(0, _inflight.get(host, 0) - 1)

_bootstrap_cache: dict = {"data": None, "fetched_at": 0.0}

_FALLBACK_RDAP_SERVERS = {
    "com":    "https://rdap.verisign.com/com/v1/",
    "net":    "https://rdap.verisign.com/net/v1/",
    "org":    "https://rdap.publicinterestregistry.org/rdap/",
    "info":   "https://rdap.identitydigital.services/rdap/",
    "biz":    "https://rdap.nic.biz/",
    "io":     "https://rdap.identitydigital.services/rdap/",
    "co":     "https://rdap.registry.co/co/",
    "ch":     "https://rdap.nic.ch/",
    "li":     "https://rdap.nic.ch/",
    "ai":     "https://rdap.nic.ai/",
    "app":    "https://pubapi.registry.google/rdap/",
    "dev":    "https://pubapi.registry.google/rdap/",
    "xyz":    "https://rdap.centralnic.com/xyz/",
    "online": "https://rdap.centralnic.com/online/",
    "site":   "https://rdap.centralnic.com/site/",
    "tech":   "https://rdap.centralnic.com/tech/",
    "store":  "https://rdap.centralnic.com/store/",
    "me":     "https://rdap.nic.me/",
    "tv":     "https://rdap.verisign.com/tv/v1/",
    "cc":     "https://rdap.verisign.com/cc/v1/",
    "us":     "https://rdap.nic.us/",
    "uk":     "https://rdap.nominet.uk/uk/",
    "de":     "https://rdap.denic.de/",
    # "eu": rdap.eu does not accept connections from our server (checked 2026-12-17/18); .eu uses port 43
}

# Port-43 WHOIS servers per TLD. Sourced from IANA's published WHOIS server data
# (https://www.iana.org/domains/root/db/). Covers all the gTLDs we also have RDAP
# for (so we have a true fallback), plus the common ccTLDs that don't have RDAP yet.
_PORT43_SERVERS = {
    # gTLDs (RDAP exists too; port-43 is the final fallback)
    "com":    "whois.verisign-grs.com",
    "net":    "whois.verisign-grs.com",
    "org":    "whois.publicinterestregistry.org",
    "biz":    "whois.nic.biz",
    "io":     "whois.nic.io",
    "co":     "whois.registry.co",
    "ai":     "whois.nic.ai",
    "xyz":    "whois.nic.xyz",
    "online": "whois.nic.online",
    "site":   "whois.nic.site",
    "tech":   "whois.nic.tech",
    "store":  "whois.nic.store",
    "me":     "whois.nic.me",
    "tv":     "whois.nic.tv",
    "cc":     "whois.nic.cc",
    "us":     "whois.nic.us",
    "uk":     "whois.nic.uk",
    "de":     "whois.denic.de",
    "eu":     "whois.eu",
    # ccTLDs commonly missing from RDAP coverage
    "fr":     "whois.nic.fr",
    "nl":     "whois.domain-registry.nl",
    "au":     "whois.auda.org.au",
    "ca":     "whois.cira.ca",
    "jp":     "whois.jprs.jp",
    "ru":     "whois.tcinet.ru",
    "cn":     "whois.cnnic.cn",
    "br":     "whois.registro.br",
    "it":     "whois.nic.it",
    "at":     "whois.nic.at",
    "pl":     "whois.dns.pl",
    "se":     "whois.iis.se",
    "no":     "whois.norid.no",
    "fi":     "whois.fi",
    "dk":     "whois.dk-hostmaster.dk",
    "be":     "whois.dns.be",
    "pt":     "whois.dns.pt",
    "ie":     "whois.weare.ie",
    "nz":     "whois.srs.net.nz",
    "za":     "whois.registry.net.za",
    "in":     "whois.nixiregistry.in",
    "kr":     "whois.kr",
    "sg":     "whois.sgnic.sg",
    "il":     "whois.isoc.org.il",
    "ar":     "whois.nic.ar",
    "tr":     "whois.trabis.gov.tr",   # whois.nic.tr no longer answers (TRABIS, 2022)
    "cz":     "whois.nic.cz",
    "ro":     "whois.rotld.ro",
    "lv":     "whois.nic.lv",
    "lt":     "whois.domreg.lt",
    "ee":     "whois.tld.ee",
    "is":     "whois.isnic.is",
    "lu":     "whois.dns.lu",
    # Special / restricted (often respond but with limited data)
    "edu":    "whois.educause.edu",
}

# Registries whose port-43 service doesn't work for us (checked 2026-12-18). Not asked; the note says why.
_PORT43_UNUSABLE = {
    "es": "the .es registry answers WHOIS only from addresses it has authorised",
    "gr": "the .gr registry has no public WHOIS server",
    "hu": "the .hu registry publishes no registration data over WHOIS",
    "ch": "the .ch registry refuses WHOIS from automated clients (its RDAP server is asked)",
    "li": "the .li registry refuses WHOIS from automated clients (its RDAP server is asked)",
    "info": "the .info registry has no WHOIS server any more (RDAP only)",
    "app": "the .app registry has no WHOIS server any more (RDAP only)",
    "dev": "the .dev registry has no WHOIS server any more (RDAP only)",
}
# Query text per server, where the plain domain isn't right. JPRS answers in Japanese unless "/e" is added.
_PORT43_QUERY = {"whois.jprs.jp": "{}/e"}

# Fallback when we have no entry for a TLD: ask IANA, parse its referral.
_PORT43_IANA = "whois.iana.org"


def _rdap_extras(data: dict) -> dict:
    """DNSSEC (True / False, None when the registry doesn't say) and the registrar's abuse contact.
    Never raises: an odd answer leaves the fields at None and the rest of the lookup untouched."""
    out: dict = {"dnssec": None, "abuse_email": None, "abuse_phone": None}
    try:
        sec = data.get("secureDNS")
        if isinstance(sec, dict):
            if isinstance(sec.get("delegationSigned"), bool):
                out["dnssec"] = sec["delegationSigned"]
            elif sec.get("dsData") or sec.get("keyData"):
                out["dnssec"] = True
        for reg in data.get("entities") or []:
            if "registrar" not in (reg.get("roles") or []):
                continue
            for ent in [reg, *(reg.get("entities") or [])]:
                if "abuse" not in (ent.get("roles") or []):
                    continue
                for item in (ent.get("vcardArray") or [None, []])[1]:
                    val = item[3][0] if isinstance(item[3], list) and item[3] else item[3]
                    if not isinstance(val, str) or not val.strip():
                        continue
                    if item[0] == "email" and not out["abuse_email"] and "@" in val:
                        out["abuse_email"] = val.strip()
                    elif item[0] == "tel" and not out["abuse_phone"]:
                        out["abuse_phone"] = val.strip().removeprefix("tel:")
    except Exception as exc:
        log.warning("rdap_extras_failed err=%s", exc)
    return out


_P43_DNSSEC = re.compile(r"^[ \t%*]*dnssec[ \t]*:[ \t]*([^\r\n]+)", re.I | re.M)
_P43_ABUSE_EMAIL = re.compile(r"^[ \t]*registrar abuse contact email[ \t]*:[ \t]*([^\s@]+@[^\s@]+)", re.I | re.M)
_P43_ABUSE_PHONE = re.compile(r"^[ \t]*registrar abuse contact phone[ \t]*:[ \t]*([+\d][^\r\n]*)", re.I | re.M)


def _port43_extras(raw: str) -> dict:
    """The same three fields from port-43 text, only where the registry names them outright."""
    out: dict = {"dnssec": None, "abuse_email": None, "abuse_phone": None}
    m = _P43_DNSSEC.search(raw)
    if m:
        v = re.sub(r"[^a-z]", "", m.group(1).lower())
        if v in ("unsigned", "unsigneddelegation", "no", "inactive", "notsigned"):
            out["dnssec"] = False
        elif v in ("signed", "signeddelegation", "yes", "active"):
            out["dnssec"] = True
    m = _P43_ABUSE_EMAIL.search(raw)
    out["abuse_email"] = m.group(1) if m else None
    m = _P43_ABUSE_PHONE.search(raw)
    out["abuse_phone"] = m.group(1).strip() if m else None
    return out


def _parse_rdap(data: dict) -> dict:
    """Normalise a raw RDAP response dict into our flat output shape."""
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar: Optional[str] = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])
            if len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = item[3]
                        break
            if registrar:
                break
    return {
        "handle":      data.get("handle"),
        "ldhName":     data.get("ldhName"),
        "status":      data.get("status", []),
        "registrar":   registrar,
        "created":     events.get("registration"),
        "updated":     events.get("last changed"),
        "expires":     events.get("expiration"),
        "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", [])],
        **_rdap_extras(data),
    }


# --- Port-43 helpers ---

# Field-name aliases seen across registries. Order matters: first match wins.
_FIELD_ALIASES = {
    "registrar": (
        "registrar", "sponsoring registrar", "registrar name", "registrant",
        "organisation", "organization",
    ),
    "created": (
        "creation date", "created", "created on", "registered on", "registered",
        "domain registration date", "registration time", "created date",
        "domain create date", "domain record activated", "registration date",
    ),
    "updated": (
        "updated date", "updated", "last updated", "last-update", "modified",
        "changed", "last modified", "domain record last updated", "last update",
    ),
    "expires": (
        "expiration date", "registry expiry date", "registrar registration expiration date",
        "expires", "expires on", "expiry", "expire date", "expire",
        "paid-till", "valid until", "domain expires", "expiry date", "renewal date",
    ),
    "handle": (
        "registry domain id", "domain id", "roid",
    ),
}
_STATUS_ALIASES = ("domain status", "status")
_NAMESERVER_ALIASES = ("name server", "nserver", "nameserver", "name servers")
_WHOIS_REFERRAL = re.compile(r"^\s*(?:whois|refer)\s*:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)


# Port-43 registries write dates in their own formats ("30/10/2002 00:00:00",
# "Fri Feb 24 1995", "20000825 20:31:02", "2010-07-04 03:53:30 +03:00", ...).
# RDAP already returns ISO 8601, so port-43 dates are converted to the same
# "YYYY-MM-DDTHH:MM:SSZ" form. Unrecognised values are returned unchanged.
_DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
    "%Y%m%d %H:%M:%S", "%Y%m%d",
    "%d/%m/%Y %H:%M:%S", "%d/%m/%Y",
    "%d.%m.%Y %H:%M:%S", "%d.%m.%Y",
    "%Y/%m/%d %H:%M:%S", "%Y/%m/%d",
    "%Y.%m.%d %H:%M:%S", "%Y.%m.%d",
    "%d-%b-%Y %H:%M:%S", "%d-%b-%Y",
    "%a %b %d %Y", "%a %b %d %H:%M:%S %Y",
    "%Y-%b-%d", "%d %B %Y", "%d-%B-%Y", "%d %b %Y",
)
_ORDINAL = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)\b", re.I)
_JST = timezone(timedelta(hours=9))
_TZ_SUFFIX = re.compile(r"\s*(?:\((?:[A-Z]{2,5})\)|UTC|GMT|[A-Z]{3,4}T)$")


def _iso_date(value):
    if not value or not isinstance(value, str):
        return value
    jst = "(JST)" in value
    v = _TZ_SUFFIX.sub("", value.strip())
    v = _ORDINAL.sub(r"\1", v).rstrip(".").strip()     # "31st December 1996", "2001-Aug-23."
    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(v, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_JST if jst else timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value


_MISS_PATTERNS = (
    "no match for", "not found", "no entries found", "no data found",
    "no such domain", "domain not found", "not registered",
)
# Short answers that mean "not now / not from you" rather than "no such domain". Checked before parsing,
# and only on short answers, so disclaimers that mention query limits don't count.
_REFUSAL = re.compile(r"daily limit|query limit|limit exceeded|too many (?:queries|requests)|not permitted|"
                      r"excessive (?:querying|queries)|rate limit", re.I)
_REFUSAL_MAX_BYTES = 600
# "[Created on]  2005/05/30" lines (JPRS, .jp). Only these keys are read; registrant and contact lines are not.
_BRACKET_LINE = re.compile(r"^(?:[a-z]\.\s*)?\[(.+?)\]\s*(.*)$")
_BRACKET_FIELDS = {
    "created on": "created", "expires on": "expires", "last updated": "updated", "last update": "updated",
    "name server": "ns", "status": "status", "state": "status",
}
# Block layouts: a "Key:" (or bare "Key") heading with its values indented below it (.edu, .je/.gg, .eu,
# .it, .nl, .uk), or "** Key:" headings with values below them (.tr).
_BLOCK_NS = ("name servers", "name server", "nameservers", "nameserver", "domain servers", "dns servers",
             "domain nameservers", "nserver")
_BLOCK_STATUS = ("domain status", "status")
_BLOCK_REGISTRAR = ("registrar", "sponsoring registrar")
_REGISTRAR_NAME_KEYS = ("name", "registrar name", "organization name", "organisation", "organization")
# Contact blocks are skipped whole: registrant and contact details are never returned.
_BLOCK_SKIP = re.compile(r"registrant|contact|admin|technical|\btech\b|billing|holder|owner|onsite", re.I)
_REGISTERED_ON = re.compile(r"^registered on:?\s+(.+?)(?:\s+at\s+[\d:.]+)?$", re.I)
_STAR_HEADING = re.compile(r"^\*\*+\s*([^*\s].*)$")    # "** Registrar:" (.tr)
_REGISTRAR_NOISE = re.compile(r"\s*[\[(][^\])]*(?:https?://|www\.|tag\s*=)[^\])]*[\])]", re.I)


# Line-start wordings for "no such domain" (checked 2026-12-18 with a made-up name on every server we use):
# .jp "No match!!", .no "% No match", .tr "No match found for", .at "% nothing found", .cn "No matching record.",
# .il "% No data was found to match", .za "No information was found matching", .pl "No information available about".
_MISS_LINE = re.compile(r"^[%>*\s-]*(?:no match\b|nothing found|no matching record|no data was found to match|"
                        r"no information was found matching|no information available about domain name|not found\b)",
                        re.I | re.M)


def _port43_miss(raw: str, domain: str = "") -> bool:
    lower = raw.lower()
    if any(pat in lower for pat in _MISS_PATTERNS) or _MISS_LINE.search(raw):
        return True
    d = domain.lower()     # .nl "x.nl is free", Radix "Domain x.site is available for registration", .pt "x.pt - No Match"
    return bool(d) and any(p in lower for p in (f"{d} is free", f"domain {d} is available for registration",
                                                f"{d} - no match"))


def _port43_refusal(raw: str) -> Optional[str]:
    if raw and len(raw) <= _REFUSAL_MAX_BYTES:
        m = _REFUSAL.search(raw)
        if m:
            return m.group(0).lower()
    return None


def _parse_port43(raw: str, domain: str) -> Optional[dict]:
    """Tolerant parser for port-43 WHOIS text: "Key: value" lines, "[Key] value" lines (JPRS), and
    blocks whose values sit indented below a heading. Contact blocks are skipped. Returns None on an
    obvious miss or when nothing useful was found."""
    if not raw or not raw.strip():
        return None
    if _port43_miss(raw, domain):
        return None

    out: dict = {
        "handle": None, "ldhName": domain, "status": [], "registrar": None,
        "created": None, "updated": None, "expires": None, "nameservers": [],
    }
    status_set: list = []
    ns_set: list = []

    def add_ns(v: str) -> None:
        parts = v.split()
        v = parts[0].lower().rstrip(".") if parts else ""
        if v and "." in v and v not in ns_set:
            ns_set.append(v)

    def add_status(v: str) -> None:
        # Strip trailing "https://icann.org/..." link present in some registries
        v = v.split(" https://", 1)[0].strip()
        if v and v not in status_set:
            status_set.append(v)

    def set_registrar(v: str) -> None:
        v = _REGISTRAR_NOISE.sub("", v).strip()
        if v and out["registrar"] is None:
            out["registrar"] = v

    def flat(key: str, value: str) -> None:
        if key in _STATUS_ALIASES:
            add_status(value)
            return
        if key in _NAMESERVER_ALIASES:
            add_ns(value)
            return
        # Single-value fields (first match wins to honor registry's own ordering)
        for canonical, aliases in _FIELD_ALIASES.items():
            if key in aliases and out[canonical] is None:
                out[canonical] = value
                break

    section, sec_indent, sec_star = None, -1, False
    for raw_line in raw.splitlines():
        exp = raw_line.expandtabs(8)
        line = exp.strip()
        if not line:
            if not sec_star:
                section = None
            continue
        if line.startswith(("%", "#", ">>>")):
            continue
        indent = len(exp) - len(exp.lstrip())
        star = False
        if line.startswith("*"):
            m = _STAR_HEADING.match(line)
            if not m:                           # "*****" banners and "* notes" are comments (.it)
                continue
            star, line = True, m.group(1)
        inside = section is not None and (indent > sec_indent or (sec_star and not star))
        if not inside:
            section, sec_star = None, False

        b = _BRACKET_LINE.match(line)
        if b:
            field = _BRACKET_FIELDS.get(b.group(1).strip().lower())
            value = b.group(2).strip()
            if field and value:
                if field == "ns":
                    add_ns(value)
                elif field == "status":
                    add_status(value)
                elif out[field] is None:
                    out[field] = value
            continue

        key, value = None, line
        if ":" in line:
            k, _, v = line.partition(":")
            if not v.startswith("//"):          # "Name (https://...)" is a value, not a key
                key, value = k.strip().lower().rstrip(". "), v.strip()

        if inside:
            if _BLOCK_SKIP.search(section):
                continue
            if section in _BLOCK_NS:
                if key is None:
                    add_ns(value)
                continue
            if section in _BLOCK_STATUS:
                if key is None:
                    add_status(value)
                continue
            if section in _BLOCK_REGISTRAR:
                if key is None or (key in _REGISTRAR_NAME_KEYS and value):
                    set_registrar(value)
                continue
            m = _REGISTERED_ON.match(line)      # other blocks (dates): "Registered on 31st December 1996 at 00:00"
            if m:
                if out["created"] is None:
                    out["created"] = m.group(1)
                continue
            if key is None:
                continue
            if value:
                flat(key, value)
            continue

        if key is None:
            # A bare short line ("Registrar", "Nameservers") can head a block of indented lines.
            if len(line) <= 40 and "." not in line:
                section, sec_indent, sec_star = line.lower(), indent, star
            continue
        if not value:
            if len(key) <= 40:
                section, sec_indent, sec_star = key, indent, star
            continue
        flat(key, value)

    out["status"] = status_set
    out["nameservers"] = ns_set
    for k in ("created", "updated", "expires"):
        out[k] = _iso_date(out[k])
    # Return None if we got essentially nothing useful (likely a thin registrar response)
    if not any([out["registrar"], out["created"], out["expires"], out["nameservers"], out["status"]]):
        return None
    out.update(_port43_extras(raw))
    return out

async def _query_port43(server: str, query: str, connect_timeout: float = PORT43_CONNECT_TIMEOUT,
                        read_timeout: float = PORT43_READ_TIMEOUT) -> Optional[str]:
    """Send `query\\r\\n` to `server:43` and read until the server closes (or PORT43_MAX_BYTES, or the
    read timeout: then whatever arrived is returned). Decoded text, or None if nothing came back."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                server, 43, family=socket.AF_INET if server in _IPV4_ONLY_HOSTS else socket.AF_UNSPEC),
            timeout=connect_timeout,
        )
    except Exception as exc:
        log.warning("port43_connect_failed server=%s err=%s", server, exc)
        return None
    try:
        writer.write((query + "\r\n").encode("utf-8", "ignore"))
        await writer.drain()
        buf = b""
        end = time.monotonic() + read_timeout
        try:
            while len(buf) < PORT43_MAX_BYTES:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                chunk = await asyncio.wait_for(reader.read(PORT43_MAX_BYTES - len(buf)), timeout=remaining)
                if not chunk:
                    break
                buf += chunk
        except asyncio.TimeoutError:
            if not buf:
                log.warning("port43_read_timeout server=%s", server)
                return None
            log.warning("port43_read_partial server=%s bytes=%s", server, len(buf))
        except (ConnectionError, OSError):
            if not buf:
                return None
        # Best-effort decode, falling back to latin-1 for non-UTF8 ccTLD responses.
        for enc in ("utf-8", "latin-1"):
            try:
                return buf.decode(enc)
            except UnicodeDecodeError:
                continue
        return buf.decode("utf-8", "replace")
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

async def _resolve_port43_server(tld: str) -> tuple[Optional[str], str]:
    """Return (server, source_label) for a TLD's port-43 WHOIS server.

    First checks the static map; if absent, queries whois.iana.org for the TLD
    and parses the `refer:` / `whois:` line from its response.
    """
    if tld in _PORT43_SERVERS:
        return _PORT43_SERVERS[tld], "static"
    iana_resp = await _query_port43(_PORT43_IANA, tld)
    if iana_resp:
        m = _WHOIS_REFERRAL.search(iana_resp)
        if m:
            return m.group(1), "iana-referral"
    return None, "no-server"


async def _try_port43_whois(domain: str, tld: str, left=None) -> tuple[Optional[dict], str]:
    """Tier 4: port-43 socket WHOIS fallback. Returns (parsed_or_None, log_msg). The note says
    "no-match" only when the registry said the domain doesn't exist (registration.py reads it)."""
    if left is None:
        _end = time.monotonic() + PORT43_CONNECT_TIMEOUT + PORT43_READ_TIMEOUT
        left = lambda: _end - time.monotonic()  # noqa: E731
    if tld in _PORT43_UNUSABLE:
        return None, f"port43[{tld}]: not used, {_PORT43_UNUSABLE[tld]}"
    server, source = await _resolve_port43_server(tld)
    if not server:
        return None, f"port43[{tld}]: no whois server"
    if _cooling(server):
        return None, f"port43[{tld}]: {server} cooling down"
    if not await _take(server, left):
        return None, f"port43[{tld}]: {server} busy"
    try:
        cap = max(0.5, left() - 0.1)
        ct = min(PORT43_CONNECT_TIMEOUT, cap)
        rt = min(PORT43_READ_TIMEOUT, cap)
        query = _PORT43_QUERY.get(server, "{}").format(domain)
        try:
            raw = await asyncio.wait_for(_query_port43(server, query, ct, rt), cap)
        except asyncio.TimeoutError:
            raw = None
    finally:
        _give(server)
    if not raw:
        _cool(server, "no response")
        return None, f"port43[{tld}]: {server} no response"
    why = _port43_refusal(raw)
    if why:
        _cool(server, f"refused: {why}", LIMIT_COOLDOWN if ("daily" in why or "not permitted" in why) else None)
        return None, f"port43[{tld}]: {server} refused ({why})"
    parsed = _parse_port43(raw, domain)
    if parsed is None:
        if _port43_miss(raw, domain):
            return None, f"port43[{tld}]: {server} no-match"
        return None, f"port43[{tld}]: {server} answer not readable ({len(raw)} bytes)"
    parsed["_source"] = f"port43:{server}" + ("" if source == "static" else " (via iana-referral)")
    return parsed, f"port43[{tld}]: ok via {server}"

# --- RDAP helpers (unchanged) ---


async def _fetch_iana_bootstrap(client: httpx.AsyncClient) -> Optional[dict]:
    """Fetch (and in-process cache) the IANA RDAP DNS bootstrap registry."""
    now = time.time()
    if _bootstrap_cache["data"] and (now - _bootstrap_cache["fetched_at"]) < IANA_BOOTSTRAP_CACHE_TTL:
        return _bootstrap_cache["data"]
    try:
        r = await client.get(
            "https://data.iana.org/rdap/dns.json",
            timeout=IANA_BOOTSTRAP_TIMEOUT,
        )
        if r.status_code == 200:
            data = r.json()
            _bootstrap_cache["data"] = data
            _bootstrap_cache["fetched_at"] = now
            return data
    except Exception as exc:
        log.warning("iana_bootstrap_failed err=%s", exc)
    return None


def _rdap_server_for_tld(bootstrap: dict, tld: str) -> Optional[str]:
    """Look up the authoritative RDAP base URL for a TLD from the bootstrap registry."""
    for entry in bootstrap.get("services", []):
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if tld in tlds and urls:
            url = urls[0]
            return url if url.endswith("/") else url + "/"
    return None


async def _try_rdap_org(client: httpx.AsyncClient, domain: str, timeout: float = RDAP_ORG_TIMEOUT):
    """Attempt lookup via rdap.org universal redirect service."""
    try:
        r = await client.get(
            f"https://rdap.org/domain/{domain}",
            headers={"Accept": "application/rdap+json"},
            timeout=timeout,
            follow_redirects=True,
        )
        if r.status_code == 200:
            return r.json(), None
        return None, f"rdap.org status {r.status_code}"
    except Exception as exc:
        return None, f"rdap.org {type(exc).__name__}: {exc}"


async def _try_direct_rdap(client: httpx.AsyncClient, base_url: str, domain: str,
                           timeout: float = DIRECT_RDAP_TIMEOUT):
    """Attempt lookup against a known RDAP base URL (over IPv4 for _IPV4_ONLY_HOSTS)."""
    if _host_of(base_url) in _IPV4_ONLY_HOSTS:
        # Binding to 0.0.0.0 makes httpx connect over IPv4. A client of its own, so other lookups
        # don't pay for building a second TLS context.
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(local_address="0.0.0.0"), headers=client.headers,
        ) as client4:
            return await _get_rdap(client4, base_url, domain, timeout)
    return await _get_rdap(client, base_url, domain, timeout)


async def _get_rdap(client: httpx.AsyncClient, base_url: str, domain: str, timeout: float):
    url = f"{base_url}domain/{domain}"
    try:
        r = await client.get(
            url,
            headers={"Accept": "application/rdap+json"},
            timeout=timeout,
            follow_redirects=True,
        )
        if r.status_code == 200:
            return r.json(), None
        return None, f"direct status {r.status_code}"
    except Exception as exc:
        return None, f"direct {type(exc).__name__}: {exc}"


async def _paced_rdap(client: httpx.AsyncClient, base_url: Optional[str], domain: str, left,
                      label: str, attempts: list):
    """One paced RDAP request (base_url None = rdap.org). Returns the RDAP JSON or None."""
    host = "rdap.org" if base_url is None else _host_of(base_url)
    if _cooling(host):
        attempts.append(f"{label}: {host} cooling down")
        return None
    if left() < 1.0 or not await _take(host, left):
        attempts.append(f"{label}: {host} busy, no time left")
        return None
    try:
        t = max(0.5, min(RDAP_ORG_TIMEOUT if base_url is None else DIRECT_RDAP_TIMEOUT, left() - 0.2))
        # httpx applies a timeout to each phase (connect, each read), so a server that trickles its
        # answer could run past it; wait_for is the hard stop that keeps the chain in budget.
        try:
            if base_url is None:
                data, err = await asyncio.wait_for(_try_rdap_org(client, domain, timeout=t), t + 0.2)
            else:
                data, err = await asyncio.wait_for(_try_direct_rdap(client, base_url, domain, timeout=t), t + 0.2)
        except asyncio.TimeoutError:
            data, err = None, f"Timeout after {t:.1f}s"
    finally:
        _give(host)
    attempts.append(f"{label}: {'ok' if data else err}")
    if not data and err and _THROTTLE.search(err):
        _cool(host, err)
    return data


async def get_whois(domain: str) -> dict:
    """WHOIS/RDAP data for *domain*. A hostname below a registered domain (mcmap.chase.com) has no
    registration of its own, so the registered domain (chase.com) is looked up instead and the
    result carries `registered_domain`. Registries only hold registered domains, so asking them
    about the hostname would only fail (R4)."""
    domain = domain.strip().lower().rstrip(".")
    parent = registrable(domain)
    if parent and parent != domain:
        out = await _whois_exact(parent)
        return {**out, "registered_domain": parent}
    return await _whois_exact(domain)


async def _whois_exact(domain: str) -> dict:
    """Return WHOIS/RDAP data for *domain* using a 4-tier fallback chain.

    Tiers (each registry asked at most once per lookup, paced per host, see the module docstring):
      1. IANA RDAP bootstrap -> the TLD's own RDAP server (HTTPS)
      2. Hardcoded RDAP base for ~22 common TLDs, when it differs from tier 1 (HTTPS)
      3. rdap.org universal redirect, only when the IANA bootstrap can't be loaded (HTTPS)
      4. Port-43 socket WHOIS (TCP/43, IANA referral for unknown TLDs)
    """
    domain = domain.strip().lower().rstrip(".")
    tld = domain.rsplit(".", 1)[-1] if "." in domain else domain
    attempts: list = []
    deadline = time.monotonic() + WHOIS_BUDGET

    def left() -> float:
        return deadline - time.monotonic()

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=3.0),
            headers={"User-Agent": "domain-intel/0.3 (+rdap)"},
        ) as client:
            bootstrap = await _fetch_iana_bootstrap(client)
            base = _rdap_server_for_tld(bootstrap, tld) if bootstrap else None
            if not bootstrap:
                attempts.append("iana: bootstrap fetch failed")
            elif not base:
                attempts.append(f"iana[{tld}]: tld not in registry")
            fallback = _FALLBACK_RDAP_SERVERS.get(tld)

            # --- Tier 1: the registry's own RDAP server, from IANA's bootstrap file ---
            if base:
                data = await _paced_rdap(client, base, domain, left, f"iana[{tld}]", attempts)
                if data:
                    out = _parse_rdap(data)
                    out["_source"] = f"iana-bootstrap:{base}"
                    return out

            # --- Tier 2: hardcoded fallback for common TLDs (only a different server) ---
            if fallback and fallback != base:
                data = await _paced_rdap(client, fallback, domain, left, f"fallback[{tld}]", attempts)
                if data:
                    out = _parse_rdap(data)
                    out["_source"] = f"fallback:{fallback}"
                    return out

            # --- Tier 3: rdap.org, only when the IANA bootstrap couldn't be loaded ---
            if not bootstrap:
                data = await _paced_rdap(client, None, domain, left, "rdap.org", attempts)
                if data:
                    out = _parse_rdap(data)
                    out["_source"] = "rdap.org"
                    return out

        # --- Tier 4: port-43 socket WHOIS (outside the httpx client context) ---
        if left() > 0.7:
            parsed, msg = await _try_port43_whois(domain, tld, left)
            attempts.append(msg)
            if parsed:
                return parsed
        else:
            attempts.append(f"port43[{tld}]: no time left")
    except asyncio.CancelledError:
        log.warning("whois_cancelled domain=%s attempts=%s", domain, attempts)
        raise

    log.warning("whois_all_sources_failed domain=%s attempts=%s", domain, attempts)
    return {
        "error":    "all RDAP and WHOIS sources failed",
        "domain":   domain,
        "attempts": attempts,
    }
