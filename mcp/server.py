"""Domain Intelligence MCP server (remote, Streamable HTTP).

Hosted at https://oti-labs.com/mcp. Each tool calls the Domain Intelligence API through
RapidAPI with the caller's own RapidAPI key, so every call is an ordinary RapidAPI call:
counted, quota-limited and billed on the caller's plan. Send the key as the
`X-RapidAPI-Key` header (or `Authorization: Bearer <key>`).

An OTI Labs key (`oti_...`: a free key with 1,000 lookups a month, prepaid credits, or both) can be
sent the same way; those calls go straight to the API, which checks the key and charges each
successful lookup to this month's free allowance first, then to prepaid credits.

Without a key, calls run keyless: 1,000 lookups per IP per calendar month (UTC) at up to 10 a
minute, the same as RapidAPI's free plan. IPv6 clients are counted per /64. Hosted clients that
call from their provider's shared addresses (Claude and ChatGPT connectors; the Smithery gateway
until it closed on 2026-10-31) share one pool per provider: 10,000 a month at up to 120 a minute. All keyless use together stops
at 2,000 calls a day. Keyless calls go straight to the local API (not through RapidAPI) and are counted in
Redis. When they run out, an API key keeps it going: a free OTI Labs key by email (1,000 more a
month), a free RapidAPI key, or prepaid OTI Labs credits. The check_usage tool reports what is
left (keyless allowance or key credits) without using a lookup.

Run:  uvicorn server:app --host 127.0.0.1 --port 8002 --proxy-headers
Test against a local API instead of RapidAPI: set DI_API_BASE and DI_PROXY_SECRET.
"""
import asyncio
import datetime
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
from typing import Annotated, Any

import httpx
import redis.asyncio as aioredis
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import Icon, ToolAnnotations
from pydantic import Field
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

RAPIDAPI_HOST = "domain-intelligence-api.p.rapidapi.com"
API_BASE = os.environ.get("DI_API_BASE", f"https://{RAPIDAPI_HOST}")
TEST_PROXY_SECRET = os.environ.get("DI_PROXY_SECRET", "")  # test mode only, unset in production
# Keyless use: counted per client IP (Caddy overwrites X-Forwarded-For with the real address),
# served by the local API with the internal proxy secret.
INTERNAL_BASE = os.environ.get("DI_INTERNAL_BASE", "http://127.0.0.1:8001")
INTERNAL_SECRET = os.environ.get("RAPIDAPI_PROXY_SECRET", "")
REDIS_URL = os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")
KEY_PREFIX = os.environ.get("MCP_KEYLESS_PREFIX", "mcp:keyless")   # tests use their own prefix
USAGE_PREFIX = os.environ.get("MCP_USAGE_PREFIX", "mcp:usage")       # daily tool-call stats, all sources
# One row per tool call, in SQLite. Off unless set; production sets it in the systemd unit and not in the
# shared env file, so a test copy can't write to the live log.
CALLS_DB = os.environ.get("MCP_CALLS_DB", "")
CALLS_KEEP_DAYS = 120
CLIENT_NAME = os.environ.get("MCP_CLIENT_NAME", "oti-labs-domain-intelligence-mcp")   # tests use their own name
KEYLESS_MONTHLY = int(os.environ.get("MCP_KEYLESS_MONTHLY", "1000"))
KEYLESS_PER_MINUTE = int(os.environ.get("MCP_KEYLESS_PER_MINUTE", "10"))
# Hosted clients call from their provider's shared egress addresses, so each provider gets one
# shared bucket instead of per-IP ones.
PROVIDER_MONTHLY = int(os.environ.get("MCP_PROVIDER_MONTHLY", "10000"))
PROVIDER_PER_MINUTE = int(os.environ.get("MCP_PROVIDER_PER_MINUTE", "120"))
KEYLESS_DAILY_CEILING = int(os.environ.get("MCP_KEYLESS_DAILY_CEILING", "2000"))   # all keyless callers
# Claude connectors: https://platform.claude.com/docs/en/api/ip-addresses (outbound).
ANTHROPIC_RANGES = [ipaddress.ip_network("160.79.104.0/21")]
# ChatGPT connectors: https://openai.com/chatgpt-connectors.json, copied here daily by
# refresh_openai_ranges.py. Without the file, ChatGPT calls are counted per IP.
OPENAI_RANGES_FILE = os.environ.get(
    "MCP_OPENAI_RANGES_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "chatgpt-connectors.json"))
# Smithery's gateway calls from Cloudflare Workers, whose shared edge addresses are also used by
# other Workers. Cloudflare sets Cf-Worker to the calling zone and a Worker can't override it, so
# Cf-Worker: smithery.ai from a Cloudflare address identifies Smithery. https://www.cloudflare.com/ips/
CLOUDFLARE_RANGES = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32")]
SMITHERY_WORKER = "smithery.ai"
PROVIDER_LABEL = {"anthropic": "Claude", "openai": "ChatGPT", "smithery": "Smithery"}
# How a user of each platform gets their own allowance (an API key sent as a header).
OWN_KEY_HINT = {
    "anthropic": ("add this server directly in your client with your own key as a header instead of using Claude's "
                  "hosted connector, e.g. claude mcp add --transport http domain-intelligence https://oti-labs.com/mcp "
                  "--header \"X-OTI-Key: oti_...\" (VS Code, Grok Build (formerly Cursor) and "
                  "Devin Desktop (formerly Windsurf) take the same header)"),
    "openai": ("add this server directly in a client that can send headers (Claude Code, VS Code, Grok Build "
               "(formerly Cursor), Devin Desktop (formerly Windsurf)) "
               "with your own key as X-OTI-Key, instead of ChatGPT's hosted connector"),
    "smithery": "add an API key in this server's connection settings on Smithery (the X-RapidAPI-Key field takes both kinds of key)",
}
VERSION = "1.5.5"
# OTI Labs keys (prepaid packs, metered keys) are checked and charged by the API itself.
OTI_KEY_PREFIX = "oti_"
KEYS_URL = "https://oti-labs.com/domain-intelligence-api#pricing"   # every way to get a key
FREE_KEY_URL = "https://oti-labs.com/free-api-key"   # free OTI Labs key by email
KEY_OPTIONS = (f"a free OTI Labs key (1,000 lookups a month, just an email, no card: {FREE_KEY_URL}), "
               "a free RapidAPI key, or prepaid OTI Labs credits (from $5 for 25,000 lookups, no subscription)")
LISTING = ("https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default"
           "/api/domain-intelligence-api")
PRICING = LISTING + "/pricing"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
Domain = Annotated[str, Field(description="Domain to look up, such as example.com. A URL or email address is "
                                          "trimmed to its domain; a leading www. is dropped.")]
Wait = Annotated[bool, Field(description="true: wait for every subdomain source (up to about 20 s) for the "
                                         "fullest list. false (default): fast first result.")]


def _limit(default: int, what: str):
    return Annotated[int, Field(description=f"Most {what} to return, live first (1 to 2000, default {default}).")]


def _read_only(title: str, open_world: bool = True) -> ToolAnnotations:
    return ToolAnnotations(title=title, read_only_hint=True, idempotent_hint=True, open_world_hint=open_world)


def _doc(fn):
    """Tool descriptions come from docstrings: fold the source line breaks and indents into plain text."""
    fn.__doc__ = " ".join((fn.__doc__ or "").split())
    return fn

mcp = MCPServer(
    name="domain-intelligence",
    title="Domain Intelligence",
    version=VERSION,
    website_url="https://oti-labs.com/mcp-server",
    icons=[Icon(src="https://oti-labs.com/favicon-192.png", mimeType="image/png", sizes=["192x192"])],
    instructions=(
        "Domain intelligence for any domain: WHOIS/RDAP registration (age, registrar, expiry), DNS "
        "records with the network that runs each address, the live SSL certificate, subdomains (live "
        "hosts with IPs and networks vs historical names) and email authentication (SPF, DMARC, DKIM). "
        "Use domain_lookup for the full picture in one call, or a single tool when only one part is "
        "needed. Pass bare domains such as example.com; a hostname such as mail.example.com also works "
        "and gets its registered domain's registration and DMARC policy. "
        f"Works without a key for {KEYLESS_MONTHLY:,} lookups a month per IP (Claude's and ChatGPT's hosted "
        "connectors each share one larger pool among all their users). After that, send an API key: an OTI Labs key "
        "(starts with oti_) as X-OTI-Key, or a RapidAPI key subscribed to the Domain Intelligence API as "
        "X-RapidAPI-Key. Either also works as Authorization: Bearer. A free OTI Labs key (1,000 lookups a "
        f"month, just an email) is at {FREE_KEY_URL}; prepaid credits and other options: {KEYS_URL}. "
        "check_usage shows how many lookups are left without using one."
    ),
)

_client: httpx.AsyncClient | None = None


def _http() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=httpx.Timeout(40.0, connect=10.0))
    return _client


def _err(outcome: str, message: str) -> ToolError:
    """A ToolError that also says, for the call log, why the lookup gave no result."""
    e = ToolError(message)
    e.outcome = outcome
    return e


def _clean_domain(domain: str) -> str:
    d = (domain or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)       # drop a scheme
    d = d.split("/")[0].split("?")[0].split("#")[0]   # drop path, query, fragment
    d = d.split("@")[-1].split(":")[0].rstrip(".")    # drop userinfo and port
    if d.startswith("www.") and d.count(".") > 1:
        d = d[4:]
    if not DOMAIN_RE.match(d):
        raise ToolError(f"'{domain}' is not a valid domain name. Pass a bare domain such as example.com.")
    return d


def _api_key(ctx: Context) -> str:
    headers = ctx.headers or {}
    key = (headers.get("x-oti-key") or headers.get("x-rapidapi-key") or "").strip()
    if not key:
        auth = (headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            key = auth[7:].strip()
    if key.startswith("${"):   # an unfilled client placeholder such as ${user_config.rapidapi_key}
        key = ""
    return key


_redis = None


def _rds():
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(REDIS_URL, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
    return _redis


def _hold_new_fields(ctx: Context) -> bool:
    """WHOIS fields added in R34 stay out of Claude's hosted connector while its directory listing edit
    is in review; every other client gets them. R8 removes this."""
    ip = ((ctx.headers or {}).get("x-forwarded-for") or "").split(",")[0].strip()
    return _bucket(ip, ctx.headers)[1] == "anthropic"


async def _fetch(ctx: Context, path: str, params: dict | None = None) -> dict[str, Any]:
    """An OTI Labs key (oti_...): the API directly, paid from the key's credits. Any other key (or
    test mode): the API through RapidAPI. No key: keyless quota."""
    key = _api_key(ctx)
    kind = "oti" if key.startswith(OTI_KEY_PREFIX) else ("rapidapi" if key or TEST_PROXY_SECRET else "keyless")
    outcome, t0 = "failed", time.monotonic()
    try:
        if kind == "oti":
            data = await _call_oti(key, path, params)
        elif kind == "rapidapi":
            data = await _call(ctx, path, params)
        else:
            data = await _keyless(ctx, path, params)
        outcome = "ok"
        # The API adds report_url (a link to the domain's web report) to every answer since R7. Tool results
        # leave it out until the Claude directory listing says so; 1.6.0 passes it through.
        if isinstance(data, dict):
            data.pop("report_url", None)
            if _hold_new_fields(ctx):
                for rec in (data, data.get("whois")):
                    if isinstance(rec, dict):
                        for k in ("dnssec", "abuse_email", "abuse_phone"):
                            rec.pop(k, None)
        return data
    except ToolError as e:
        outcome = getattr(e, "outcome", "failed")
        raise
    finally:
        await _track(ctx, _tool_name(path), kind, outcome, key, int((time.monotonic() - t0) * 1000))


async def _domain(ctx: Context, domain: str, tool: str) -> str:
    """The cleaned domain. A name that isn't valid costs no lookup, but the call log still shows it."""
    try:
        return _clean_domain(domain)
    except ToolError:
        key = _api_key(ctx)
        kind = "oti" if key.startswith(OTI_KEY_PREFIX) else ("rapidapi" if key or TEST_PROXY_SECRET else "keyless")
        await _track(ctx, tool, kind, "invalid", key, 0)
        raise


_TOOL_BY_SEGMENT = {"whois": "whois_lookup", "dns": "dns_records", "ssl": "ssl_certificate",
                    "subdomains": "subdomains", "email-security": "email_security"}


def _tool_name(path: str) -> str:
    if path.startswith("/lookup/"):
        return "domain_lookup"
    return _TOOL_BY_SEGMENT.get(path.rstrip("/").rsplit("/", 1)[-1], "other")


def _log_error(what: str, e: Exception) -> None:
    print(f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ} {what} not written: "
          f"{type(e).__name__}: {str(e)[:200]}", file=sys.stderr, flush=True)


_pruned = None   # the UTC day old rows were last removed


def _write_call(row: tuple) -> None:
    global _pruned
    c = sqlite3.connect(CALLS_DB, timeout=5, isolation_level=None)
    try:
        if _pruned != row[0][:10]:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("CREATE TABLE IF NOT EXISTS mcp_calls(ts TEXT NOT NULL, tool TEXT NOT NULL, source TEXT NOT NULL, "
                      "outcome TEXT NOT NULL, ms INTEGER NOT NULL, caller TEXT NOT NULL, app TEXT NOT NULL, key_hash TEXT)")
            c.execute("CREATE INDEX IF NOT EXISTS mcp_calls_ts ON mcp_calls(ts)")
            old = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=CALLS_KEEP_DAYS)
            c.execute("DELETE FROM mcp_calls WHERE ts < ?", (old.strftime("%Y-%m-%dT%H:%M:%SZ"),))
            _pruned = row[0][:10]
        c.execute("INSERT INTO mcp_calls VALUES(?,?,?,?,?,?,?,?)", row)
    finally:
        c.close()


async def _track(ctx: Context, tool: str, kind: str, outcome: str, key: str = "", ms: int = 0) -> None:
    """Record a tool call, whatever its source and outcome: in the daily counters and, when MCP_CALLS_DB is
    set, as one row in the call log. The caller is a one-way hash of (quota bucket, user agent) kept with the
    user agent, so reports can tell assistant apps from directory probers. An OTI Labs key is kept as the
    same one-way hash the key store uses. No keys, domains or addresses are stored. A failed write never
    fails the lookup, but it is reported in the service log."""
    try:
        h = ctx.headers or {}
        ip = (h.get("x-forwarded-for") or "").split(",")[0].strip()
        bucket, provider = _bucket(ip, h)
        src = (provider or "keyless") if kind == "keyless" else kind
        ua = h.get("user-agent") or ""
        if not ua and h.get("cf-worker"):   # Cloudflare's name for the calling Worker's owner (can't be faked)
            ua = "cf-worker " + h.get("cf-worker", "")[:60]
        ua = re.sub(r"[\r\n|]", " ", ua or "-")[:100]
        now = datetime.datetime.now(datetime.timezone.utc)
        caller = hashlib.sha256(f"{bucket}|{ua}".encode()).hexdigest()[:16]
    except Exception as e:
        _log_error("MCP call", e)
        return
    try:
        k, kc = f"{USAGE_PREFIX}:{now:%Y-%m-%d}", f"{USAGE_PREFIX}:callers:{now:%Y-%m-%d}"
        p = _rds().pipeline()
        if outcome == "invalid":   # no lookup was made, so it stays out of the lookup totals
            p.hincrby(k, "meta:invalid", 1)
        else:
            p.hincrby(k, "calls", 1)
            p.hincrby(k, "ok" if outcome == "ok" else "refused_or_failed", 1)
            p.hincrby(k, f"src:{src}", 1)
            p.hincrby(k, f"tool:{tool}", 1)
            p.hincrby(kc, f"{caller}|{src}|{ua}", 1)
            p.expire(kc, 120 * 86400)
        p.expire(k, 120 * 86400)
        await p.execute()
    except Exception as e:
        _log_error("MCP counter", e)
    if CALLS_DB:
        key_hash = hashlib.sha256(key.encode()).hexdigest() if kind == "oti" else None
        try:
            await asyncio.to_thread(_write_call, (now.strftime("%Y-%m-%dT%H:%M:%SZ"), tool, src, outcome, ms, caller, ua, key_hash))
        except Exception as e:
            _log_error("MCP call log", e)


async def _call_oti(key: str, path: str, params: dict | None) -> dict[str, Any]:
    headers = {"X-OTI-Key": key, "User-Agent": f"{CLIENT_NAME}/{VERSION}"}
    try:
        r = await _http().get(f"{INTERNAL_BASE}{path}", params=params or None, headers=headers)
    except httpx.TimeoutException:
        raise ToolError("The lookup timed out. Try again; repeat lookups are served from cache.")
    except httpx.HTTPError as e:
        raise ToolError(f"Could not reach the API: {type(e).__name__}.")
    if r.status_code in (401, 402):
        try:
            detail = r.json().get("detail") or ""
        except ValueError:
            detail = ""
        raise _err("no_credits" if r.status_code == 402 else "bad_key", detail or f"The OTI Labs key was rejected (HTTP {r.status_code}): {KEYS_URL}")
    if r.status_code == 429:
        raise _err("limit", "Too many requests per minute for this key. Wait a moment and try again.")
    data = _parse(r)
    left = r.headers.get("x-credits-remaining")
    free = r.headers.get("x-free-remaining")
    if free and free.isdigit() and left and left.isdigit():
        paid = max(0, int(left) - int(free))
        renews = r.headers.get("x-free-renews") or ""
        note = f"{int(free):,} free lookups left this month on this OTI Labs key"
        note += f" (renews {renews})" if renews else ""
        note += f", plus {paid:,} prepaid credits." if paid else "."
        data["_credits"] = note
    elif left and left.isdigit():
        data["_credits"] = f"{int(left):,} credits left on this OTI Labs key."
    return data


_openai = {"nets": [], "mtime": None, "checked": None}


def _openai_ranges() -> list:
    """ChatGPT connector ranges from the local file, re-read when it changes (checked once a minute).
    A missing or broken file keeps the last good list."""
    now = time.monotonic()
    if _openai["checked"] is not None and now - _openai["checked"] < 60:
        return _openai["nets"]
    _openai["checked"] = now
    try:
        mtime = os.stat(OPENAI_RANGES_FILE).st_mtime
        if mtime != _openai["mtime"]:
            with open(OPENAI_RANGES_FILE, encoding="utf-8") as f:
                prefixes = json.load(f)["prefixes"]
            _openai["nets"] = [ipaddress.ip_network(p.get("ipv4Prefix") or p["ipv6Prefix"], strict=False)
                               for p in prefixes]
            _openai["mtime"] = mtime
    except Exception:
        pass
    return _openai["nets"]


def _bucket(ip: str, headers=None) -> tuple[str, str | None]:
    """Quota bucket for a client address and the provider it belongs to, if any: a provider's shared
    bucket, the /64 for IPv6, otherwise the IPv4 address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown", None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if ((headers or {}).get("cf-worker") or "").strip().lower() == SMITHERY_WORKER \
            and any(addr in n for n in CLOUDFLARE_RANGES):
        return "provider:smithery", "smithery"
    if any(addr in n for n in ANTHROPIC_RANGES):
        return "provider:anthropic", "anthropic"
    if any(addr in n for n in _openai_ranges()):
        return "provider:openai", "openai"
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{addr}/64", strict=False)), None
    return str(addr), None


async def _keyless(ctx: Context, path: str, params: dict | None) -> dict[str, Any]:
    ip = ((ctx.headers or {}).get("x-forwarded-for") or "").split(",")[0].strip()
    bucket, provider = _bucket(ip, ctx.headers)
    label = PROVIDER_LABEL.get(provider or "", "")
    monthly, per_minute = (PROVIDER_MONTHLY, PROVIDER_PER_MINUTE) if provider else (KEYLESS_MONTHLY, KEYLESS_PER_MINUTE)
    now = datetime.datetime.now(datetime.timezone.utc)
    month_key = f"{KEY_PREFIX}:{bucket}:{now:%Y-%m}"
    day_key = f"{KEY_PREFIX}:calls:{now:%Y-%m-%d}"   # keyless calls served today, also the daily ceiling
    used = None
    counted = False
    try:
        r = _rds()
        minute_key = f"{KEY_PREFIX}:min:{bucket}:{now:%Y%m%d%H%M}"
        pipe = r.pipeline()
        pipe.incr(minute_key); pipe.expire(minute_key, 120)
        if (await pipe.execute())[0] > per_minute:
            if provider:
                raise _err("limit", f"Keyless lookups through {label} share a limit of {per_minute} a "
                                "minute. Wait a moment and try again.")
            raise _err("limit", f"Keyless use is limited to {per_minute} lookups a minute. Wait a "
                            f"moment, or send an API key as X-OTI-Key or X-RapidAPI-Key: {KEYS_URL}")
        pipe = r.pipeline()
        pipe.incr(month_key); pipe.expire(month_key, 40 * 86400)
        used = (await pipe.execute())[0]
        if used > monthly:
            if provider:
                raise _err("limit",
                    f"The keyless pool shared by everyone using this server through {label} ({monthly:,} "
                    f"lookups a month) is used up. To keep going, {OWN_KEY_HINT[provider]}. Free key "
                    f"(1,000 lookups a month, just an email): {FREE_KEY_URL}. Other options: {KEYS_URL}")
            raise _err("limit",
                f"The {monthly:,} free keyless lookups for this month are used up. To keep going, send "
                f"an API key: {KEY_OPTIONS}. Send an OTI Labs key as X-OTI-Key and a RapidAPI key as "
                f"X-RapidAPI-Key. Keys: {KEYS_URL}")
        pipe = r.pipeline()
        pipe.incr(day_key); pipe.expire(day_key, 120 * 86400)
        if (await pipe.execute())[0] > KEYLESS_DAILY_CEILING:
            pipe = r.pipeline()
            pipe.decr(day_key); pipe.decr(month_key)   # a refused call doesn't count
            await pipe.execute()
            raise _err("limit",
                "Keyless capacity on this server is used up for today; it resets at 00:00 UTC. To keep "
                f"going now, send an API key as X-OTI-Key or X-RapidAPI-Key: {KEY_OPTIONS}. {KEYS_URL}")
        counted = True
        stats = r.pipeline()   # anonymous adoption stats: distinct (hashed) callers and calls by source, per month
        stats.sadd(f"{KEY_PREFIX}:ips:{now:%Y-%m}", hashlib.sha256(bucket.encode()).hexdigest()[:16])
        stats.expire(f"{KEY_PREFIX}:ips:{now:%Y-%m}", 120 * 86400)
        stats.hincrby(f"{KEY_PREFIX}:src:{now:%Y-%m}", provider or "ip", 1)
        stats.expire(f"{KEY_PREFIX}:src:{now:%Y-%m}", 120 * 86400)
        await stats.execute()
    except ToolError:
        raise
    except Exception:
        used = None   # Redis trouble: serve the call rather than fail it
    headers = {"X-RapidAPI-Proxy-Secret": INTERNAL_SECRET, "User-Agent": f"{CLIENT_NAME}/keyless"}
    try:
        resp = await _http().get(f"{INTERNAL_BASE}{path}", params=params or None, headers=headers)
    except httpx.HTTPError as e:
        if counted:
            await _refund(month_key, day_key)
        raise ToolError(f"Could not reach the API: {type(e).__name__}. Try again in a moment.")
    if resp.status_code >= 500 or resp.status_code in (401, 403):
        if counted:
            await _refund(month_key, day_key)
        raise ToolError(f"The API returned HTTP {resp.status_code}. Try again in a moment.")
    data = _parse(resp)
    if counted and _nothing_read(data):
        await _refund(month_key, day_key)
        used -= 1
    if used is not None:
        left = max(0, monthly - used)
        if provider:
            data["_keyless"] = (f"{left:,} of {monthly:,} lookups left this month in the keyless pool shared by "
                                f"all {label} users. For lookups of your own, {OWN_KEY_HINT[provider]}. Free "
                                f"key: {FREE_KEY_URL}")
        else:
            data["_keyless"] = (f"{left:,} of {monthly:,} free keyless lookups left this month. For 1,000 "
                                f"more a month, get a free OTI Labs key by email and send it as X-OTI-Key: "
                                f"{FREE_KEY_URL}")
    return data


_SECTIONS = ("dns", "whois", "ssl", "subdomains", "email_security")


def _nothing_read(data: Any) -> bool:
    """An answer with nothing in it but an error uses no lookup (the API does the same for keys). A domain
    that isn't registered is an answer."""
    if not isinstance(data, dict) or data.get("registered") is False:
        return False
    if "error" in data:
        return True
    parts = [data.get(k) for k in _SECTIONS]
    return all(isinstance(p, dict) and "error" in p for p in parts)


async def _refund(*keys: str) -> None:
    try:
        pipe = _rds().pipeline()
        for k in keys:
            pipe.decr(k)
        await pipe.execute()
    except Exception:
        pass


def _parse(r: httpx.Response) -> dict[str, Any]:
    if r.status_code == 400:
        raise _err("rejected_name", "The API rejected the domain as invalid.")
    if r.status_code >= 400:
        raise ToolError(f"The API returned HTTP {r.status_code}. Try again in a moment.")
    try:
        data = r.json()
    except ValueError:
        raise ToolError("The API returned a response that was not JSON.")
    return data if isinstance(data, dict) else {"result": data}


async def _call(ctx: Context, path: str, params: dict | None = None) -> dict[str, Any]:
    key = _api_key(ctx)
    headers = {"X-RapidAPI-Key": key, "X-RapidAPI-Host": RAPIDAPI_HOST,
               "User-Agent": f"{CLIENT_NAME}/1.0"}
    if TEST_PROXY_SECRET:
        headers["X-RapidAPI-Proxy-Secret"] = TEST_PROXY_SECRET
    try:
        r = await _http().get(f"{API_BASE}{path}", params=params or None, headers=headers)
    except httpx.TimeoutException:
        raise ToolError("The lookup timed out. Try again; repeat lookups are served from cache.")
    except httpx.HTTPError as e:
        raise ToolError(f"Could not reach the API: {type(e).__name__}.")
    if r.status_code in (401, 403):
        raise _err("bad_key",
            f"RapidAPI rejected the key (HTTP {r.status_code}). Make sure the key is subscribed to the "
            f"Domain Intelligence API (free plan: 1,000 requests a month): {PRICING}. Or use an OTI "
            f"Labs key (starts with oti_); a free one with 1,000 lookups a month is at {FREE_KEY_URL}")
    if r.status_code == 429:
        raise _err("limit",
            "Quota or rate limit reached (HTTP 429). The free RapidAPI plan allows 1,000 requests a "
            "month. For more: a free OTI Labs key adds another 1,000 a month (just an email: "
            f"{FREE_KEY_URL}); RapidAPI PRO is $9.99/mo for 50,000; prepaid OTI Labs credits start at "
            f"$5 for 25,000 with no subscription: {KEYS_URL}")
    return _parse(r)


def _trim_subdomains(s, limit: int):
    """Keep the first `limit` live hosts and names so a big zone doesn't flood the context."""
    if not isinstance(s, dict):
        return s
    out = dict(s)
    live, names = s.get("live") or [], s.get("subdomains") or []
    out["live"], out["subdomains"] = live[:limit], names[:limit]
    if len(live) > limit or len(names) > limit:
        out["truncated"] = (f"Showing the first {limit} of {len(live)} live hosts and {len(names)} names "
                            "(live first). Raise limit (max 2000) for more.")
    return out


def _trim_sans(s, limit: int = 50):
    if isinstance(s, dict) and isinstance(s.get("sans"), list) and len(s["sans"]) > limit:
        s = dict(s)
        s["sans_count"] = len(s["sans"])
        s["sans"] = s["sans"][:limit]
    return s


def _clamp(limit: int) -> int:
    return max(1, min(int(limit or 100), 2000))


@mcp.tool(title="Full domain lookup", annotations=_read_only("Full domain lookup"), structured_output=True)
@_doc
async def domain_lookup(domain: Domain, ctx: Context, wait: Wait = False,
                        subdomain_limit: _limit(50, "subdomain hosts and names") = 50) -> dict[str, Any]:
    """Full report on a domain in one call: WHOIS/RDAP registration, DNS records, live SSL
    certificate, subdomains (live hosts with IPs first) and email authentication (SPF, DMARC, DKIM).
    Use it to triage a suspicious domain or profile a company's domain. If one section fails it comes
    back as an object with an `error` field and the rest is unaffected. `registered` is false only when
    the registry has no record of the domain and it has no DNS records (a `note` says so and the
    subdomain search is skipped), true when WHOIS or DNS shows it exists, and null when it can't be
    told (a rate-limited or silent registry, or a hostname below a registered domain; a `note` then
    names the parent domain). For a hostname, `whois` is the registered domain's record
    (`whois.registered_domain` names it) and a hostname without its own DMARC record gets that
    domain's policy (`email_security.dmarc.inherited_from`). `dns.networks` and the live hosts name
    the network (ASN and organisation) behind each address. Set wait=true to wait for every subdomain
    source (up to about 20 s) instead of the fast first result."""
    d = await _domain(ctx, domain, "domain_lookup")
    data = await _fetch(ctx, f"/lookup/{d}", {"wait": 1} if wait else None)
    data["subdomains"] = _trim_subdomains(data.get("subdomains"), _clamp(subdomain_limit))
    data["ssl"] = _trim_sans(data.get("ssl"))
    return data


@mcp.tool(title="WHOIS / RDAP lookup", annotations=_read_only("WHOIS / RDAP lookup"), structured_output=True)
@_doc
async def whois_lookup(domain: Domain, ctx: Context) -> dict[str, Any]:
    """Registration data for a domain: registrar, created, updated and expiry dates, nameservers and
    status. RDAP first (rdap.org, IANA bootstrap, 22 fallback servers), then port-43 WHOIS as a
    fallback (some ccTLD registries publish little or nothing). `_source` says which one answered. Use it for domain age, expiry or registrar checks.
    If the domain isn't registered, the result also has `registered: false` and a `note` saying so.
    Hostnames have no registration of their own: for a hostname below a registered domain (such as
    mail.example.com) the result is the registered domain's record, `registered_domain` names that
    domain and a `note` says so."""
    d = await _domain(ctx, domain, "whois_lookup")
    return await _fetch(ctx, f"/domain/{d}/whois")


@mcp.tool(title="DNS records", annotations=_read_only("DNS records"), structured_output=True)
@_doc
async def dns_records(domain: Domain, ctx: Context) -> dict[str, Any]:
    """DNS records for a domain: A, AAAA, MX, TXT, NS, CAA and SOA, resolved in parallel.
    `networks` maps each A and AAAA address to the network that announces it: `asn`, `as_name` and
    `network` (the organisation, such as Cloudflare or Amazon). That is the hosting, cloud or CDN
    operator, which is not always the domain's owner, and not a location.
    If the domain isn't registered, the result also has `registered: false` and a `note` saying so."""
    d = await _domain(ctx, domain, "dns_records")
    return await _fetch(ctx, f"/domain/{d}/dns")


@mcp.tool(title="SSL certificate", annotations=_read_only("SSL certificate"), structured_output=True)
@_doc
async def ssl_certificate(domain: Domain, ctx: Context) -> dict[str, Any]:
    """The certificate a domain serves on port 443, from a live TLS handshake: issuer, subject,
    valid_from, valid_to, days_until_expiry, SANs, signature algorithm and serial number.
    If the domain isn't registered, the result also has `registered: false` and a `note` saying so."""
    d = await _domain(ctx, domain, "ssl_certificate")
    return _trim_sans(await _fetch(ctx, f"/domain/{d}/ssl"))


@mcp.tool(title="Subdomains", annotations=_read_only("Subdomains"), structured_output=True)
@_doc
async def subdomains(domain: Domain, ctx: Context, wait: Wait = False,
                     limit: _limit(100, "live hosts and names") = 100) -> dict[str, Any]:
    """Subdomains of a domain from certificate transparency logs, passive DNS and DNS brute force.
    `live` lists hosts that resolve now, each with its IP and the network that announces it (`asn`,
    `as_name`, `network`; null when `ip` is a CNAME target); `subdomains` lists every name found, live
    first; `pools` summarises large shared-infrastructure zones. The first lookup of a domain is a fast
    snapshot and later ones are fuller; set wait=true to wait for every source (up to about 20 s).
    If the domain isn't registered, the result also has `registered: false` and a `note` saying so. The search is then skipped."""
    d = await _domain(ctx, domain, "subdomains")
    data = await _fetch(ctx, f"/domain/{d}/subdomains", {"wait": 1} if wait else None)
    return _trim_subdomains(data, _clamp(limit))


@mcp.tool(title="Email security (SPF, DMARC, DKIM)", annotations=_read_only("Email security (SPF, DMARC, DKIM)"), structured_output=True)
@_doc
async def email_security(domain: Domain, ctx: Context) -> dict[str, Any]:
    """Email authentication for a domain: SPF and DMARC records, and DKIM keys found by probing about
    29 common selectors (Google, Microsoft 365, Mailchimp, SendGrid and others). Custom selectors
    may not be found. `dmarc.policy` is the policy that applies (none, quarantine or reject). A
    hostname with no DMARC record of its own is covered by its registered domain's record (RFC 7489:
    its sp= policy if set, otherwise p=): `dmarc.present` stays false, `dmarc.inherited_from` names
    that domain and `dmarc.inherited_records` holds its record. SPF is never inherited.
    If the domain isn't registered, the result also has `registered: false` and a `note` saying so."""
    d = await _domain(ctx, domain, "email_security")
    return await _fetch(ctx, f"/domain/{d}/email-security")


def _month_reset(now: datetime.datetime) -> str:
    y, m = (now.year + 1, 1) if now.month == 12 else (now.year, now.month + 1)
    return f"{y:04d}-{m:02d}-01T00:00:00Z"


async def _keyless_usage(ctx: Context) -> dict[str, Any]:
    """What the keyless counters say for this caller. Reads only; nothing is counted."""
    ip = ((ctx.headers or {}).get("x-forwarded-for") or "").split(",")[0].strip()
    bucket, provider = _bucket(ip, ctx.headers)
    monthly, per_minute = (PROVIDER_MONTHLY, PROVIDER_PER_MINUTE) if provider else (KEYLESS_MONTHLY, KEYLESS_PER_MINUTE)
    now = datetime.datetime.now(datetime.timezone.utc)
    used = day_used = None
    try:
        r = _rds()
        used, day_used = await r.mget(f"{KEY_PREFIX}:{bucket}:{now:%Y-%m}", f"{KEY_PREFIX}:calls:{now:%Y-%m-%d}")
        used, day_used = min(int(used or 0), monthly), int(day_used or 0)
    except Exception:
        pass
    if provider:
        counted = (f"One pool shared by everyone using this server through {PROVIDER_LABEL[provider]}'s "
                   "hosted connector (calls arrive from its shared addresses, so they can't be told apart).")
    else:
        counted = "Per client IP address (IPv6: per /64), per calendar month in UTC."
    out: dict[str, Any] = {
        "key": "none (keyless)",
        "counted": counted,
        "monthly_limit": monthly,
        "used_this_month": used,
        "left_this_month": None if used is None else max(0, monthly - used),
        "resets": _month_reset(now),
        "per_minute_limit": per_minute,
        "server_daily_limit": {
            "limit": KEYLESS_DAILY_CEILING,
            "left_today": None if day_used is None else max(0, KEYLESS_DAILY_CEILING - day_used),
            "resets": f"{(now + datetime.timedelta(days=1)):%Y-%m-%d}T00:00:00Z",
            "note": "All keyless use on this server together. Rarely reached.",
        },
        "what_counts": "Each lookup tool call that returns a result. check_usage itself and calls the "
                       "server refuses are not counted.",
        "when_used_up": ("Lookup tools return an error saying the free keyless lookups for this month are used "
                         "up, with how to add a key. Nothing is broken; it resumes at the reset time, or "
                         "right away with a key."),
        "more_lookups": (f"A free OTI Labs key adds 1,000 a month (just an email): {FREE_KEY_URL}. Send it as "
                         f"the X-OTI-Key header. Prepaid credits and other options: {KEYS_URL}"),
    }
    if used is None:
        out["note"] = "The usage counter couldn't be read just now. Try again in a moment."
    if provider:
        out["more_lookups"] = (f"For lookups of your own, {OWN_KEY_HINT[provider]}. Free key (1,000 a month, "
                               f"just an email): {FREE_KEY_URL}")
    return out


async def _oti_usage(ctx: Context, key: str) -> dict[str, Any]:
    ip = ((ctx.headers or {}).get("x-forwarded-for") or "").split(",")[0].strip()
    headers = {"X-OTI-Key": key, "User-Agent": f"{CLIENT_NAME}/{VERSION}"}
    if ip:
        headers["X-Forwarded-For"] = ip   # the API rate-limits key checks per client, not per MCP server
    try:
        r = await _http().get(f"{INTERNAL_BASE}/key/status", headers=headers)
    except httpx.HTTPError as e:
        raise ToolError(f"Could not reach the API: {type(e).__name__}. Try again in a moment.")
    if r.status_code == 401:
        raise ToolError(f"That OTI Labs key isn't recognised. Keys start with oti_. A free one: {FREE_KEY_URL}")
    if r.status_code == 429:
        raise ToolError("Too many usage checks. Wait a minute and try again.")
    st = _parse(r)
    out: dict[str, Any] = {"key": f"OTI Labs key {st.get('key', '')}", "status": st.get("status")}
    if st.get("unlimited"):
        out["credits"] = "unlimited"
    else:
        out["lookups_left"] = st.get("credits_remaining")
        if st.get("free_monthly"):
            out["free_monthly"] = st.get("free_monthly")
            out["free_left_this_month"] = st.get("free_left")
            out["free_renews"] = st.get("free_renews")
        out["prepaid_credits_left"] = st.get("credits_paid")
    out["used_today"] = st.get("used_today")
    out["used_last_30_days"] = st.get("used_last_30_days")
    out["what_counts"] = ("Each lookup that returns a result uses one: this month's free calls first, then "
                          "prepaid credits. Failed calls are refunded. check_usage is free.")
    out["when_used_up"] = (f"Lookup tools return an error (HTTP 402) with the renewal date or where to buy "
                           f"credits: {KEYS_URL}. Buying with the same email tops up this key.")
    out["details"] = "Daily chart and balance: https://oti-labs.com/my-key"
    return out


@mcp.tool(title="Usage and limits", annotations=_read_only("Usage and limits", open_world=False), structured_output=True)
@_doc
async def check_usage(ctx: Context) -> dict[str, Any]:
    """How many lookups this connection has left, and what happens at the limit. Without a key: the
    free keyless allowance (used, left, reset time; Claude's and ChatGPT's hosted connectors each
    have one pool shared by all their users). With an OTI Labs key: free calls and prepaid credits left. With a RapidAPI key: where to
    see that plan's quota. Doesn't use a lookup."""
    key = _api_key(ctx)
    try:
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        await _rds().hincrby(f"{USAGE_PREFIX}:{day}", "meta:usage_checks", 1)
    except Exception:
        pass
    if key.startswith(OTI_KEY_PREFIX):
        return await _oti_usage(ctx, key)
    if key:
        return {"key": "RapidAPI key",
                "counted": "By RapidAPI, on the plan this key is subscribed to (free plan: 1,000 requests a month).",
                "details": f"See the quota and usage in your RapidAPI dashboard: {PRICING}",
                "when_used_up": "Lookup tools return a quota error (HTTP 429) with upgrade options.",
                "more_lookups": f"A free OTI Labs key adds 1,000 a month (just an email): {FREE_KEY_URL}"}
    return await _keyless_usage(ctx)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request):
    return JSONResponse({"status": "ok", "server": "domain-intelligence-mcp", "version": VERSION})


# Public server with per-call key auth, so DNS-rebinding protection (meant for local servers)
# is off; CORS is open so browser-based MCP clients can connect.
app = mcp.streamable_http_app(
    streamable_http_path="/mcp",
    json_response=True,
    stateless_http=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Mcp-Session-Id", "Mcp-Protocol-Version"],
)
