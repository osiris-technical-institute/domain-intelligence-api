"""FastAPI entrypoint for Domain Intelligence service (Sprint D)."""
import asyncio
import logging
import os
import time
import re
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, HTMLResponse

from app.dns_lookup import get_dns_records
from app.ssl_lookup import get_ssl_info
from app.whois_lookup import get_whois
from app.subdomains import get_subdomains, sources_enriching, set_caller as _subs_set_caller
from app.email_security import get_email_security
from app import networks as _nets  # R4 networks: who runs each address (local ip2asn data)
from app import registration as _reg
from app.cache import cached_call, get_cached, set_cached, get_client as get_redis
from app.metrics import (
    REQUEST_COUNT, REQUEST_LATENCY, CACHE_HITS, CACHE_MISSES, INFLIGHT, render as render_metrics,
)
from app.timeouts import with_timeout
from app.logging_config import configure as configure_logging
from app.report import render_report_cached, render_reports_index_cached

configure_logging()
log = logging.getLogger("domain-intel")

PROXY_SECRET = os.environ.get("RAPIDAPI_PROXY_SECRET", "")
AUTH_BYPASS_PATHS = {"/health", "/docs", "/openapi.json", "/redoc", "/metrics", "/sitemap.xml", "/robots.txt", "/reports", "/demo-preview-rotation"}
AUTH_BYPASS_PREFIXES = ("/demo/", "/demo-preview/", "/report/")

_SUBS_BOT_UA = re.compile(
    r"bot|crawl|spider|slurp|scrap|fetch|preview|monitor|checker|curl|wget|python|httpx|aiohttp|"
    r"go-http|okhttp|java/|axios|node|undici|headless|phantom|selenium|playwright|puppeteer|"
    r"libwww|httpclient|facebookexternalhit|bytespider|gptbot|claude|perplexity|ahrefs|semrush|"
    r"petal|yandex|baidu|bing|google|applebot|duckduck|mj12|dotbot|dataforseo|lighthouse|pingdom|"
    r"uptime", re.I)


def _subs_caller_kind(request) -> str:
    """human / bot by user agent, for subdomains.set_caller (allowance priority only; never
    blocks). "api" is set in request_pipeline, only once the key check has passed."""
    h = request.headers
    ua = h.get("user-agent", "")
    if ua.startswith("Mozilla/") and h.get("accept-language") and not _SUBS_BOT_UA.search(ua):
        return "human"
    return "bot"

app = FastAPI(
    title="Domain Intelligence API",
    version="0.10.0",
    description="Aggregated WHOIS, DNS, SSL, subdomains, and email security intelligence for any domain.",
)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


@app.on_event("startup")
async def _startup():
    try:
        await get_redis().ping()
        log.info("redis_connected")
    except Exception as e:
        log.warning("redis_unavailable err=%s", e)


@app.middleware("http")
async def request_pipeline(request: Request, call_next):
    """Auth + structured logging + metrics in one pass."""
    rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
    request.state.request_id = rid
    path = request.url.path
    method = request.method
    t0 = time.time()
    INFLIGHT.inc()
    status = 500
    try:
        _subs_set_caller(_subs_caller_kind(request))
        # Auth
        if path not in AUTH_BYPASS_PATHS and not any(path.startswith(p) for p in AUTH_BYPASS_PREFIXES) and PROXY_SECRET:
            incoming = request.headers.get("X-RapidAPI-Proxy-Secret", "")
            if not incoming or incoming != PROXY_SECRET:
                status = 401
                resp = JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized", "detail": "Missing or invalid X-RapidAPI-Proxy-Secret header."},
                )
                resp.headers["x-request-id"] = rid
                return resp
        if path not in AUTH_BYPASS_PATHS and not any(path.startswith(p) for p in AUTH_BYPASS_PREFIXES):
            _subs_set_caller("api")      # past the key check (or no secret set: the operator's own API)
        response = await call_next(request)
        status = response.status_code
        response.headers["x-request-id"] = rid
        return response
    finally:
        elapsed = time.time() - t0
        INFLIGHT.dec()
        # Normalize endpoint label (collapse domain segments)
        endpoint_label = _label(path)
        try:
            REQUEST_COUNT.labels(method=method, endpoint=endpoint_label, status=str(status)).inc()
            REQUEST_LATENCY.labels(endpoint=endpoint_label).observe(elapsed)
        except Exception:
            pass
        log.info(
            "request",
            extra={
                "request_id": rid,
                "method": method,
                "path": path,
                "endpoint": endpoint_label,
                "status": status,
                "latency_ms": int(elapsed * 1000),
                "client": request.client.host if request.client else None,
                "ua": request.headers.get("user-agent", "")[:120],
            },
        )


def _label(path: str) -> str:
    """Collapse /domain/{x}/dns -> /domain/:d/dns for low-cardinality metrics."""
    parts = path.split("/")
    if len(parts) >= 4 and parts[1] == "domain":
        parts[2] = ":d"
        return "/".join(parts)
    return path


def _validate(domain: str) -> str:
    domain = (domain or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise HTTPException(status_code=400, detail="invalid domain")
    return domain


async def _cached(namespace: str, domain: str, fn):
    value, hit = await cached_call(namespace, domain, fn)
    if hit:
        CACHE_HITS.labels(namespace=namespace).inc()
    else:
        CACHE_MISSES.labels(namespace=namespace).inc()
    return value, hit


async def _reg_fields(d: str, dns_val=None, whois_val=None) -> dict:
    """{"registered": False, "note": ...} when d is not registered, else {}. Uses the cached DNS
    and WHOIS results and only looks WHOIS up when the name has no DNS at all."""
    if _reg.registrable(d) != d:
        return {}
    try:
        if dns_val is None:
            dns_val, _ = await _cached("dns", d, lambda: with_timeout("dns", lambda: get_dns_records(d)))
        if not _reg.dns_empty(dns_val):
            return {}
        if whois_val is None:
            whois_val, _ = await _cached("whois", d, lambda: with_timeout("whois", lambda: get_whois(d)))
    except Exception:
        return {}
    if _reg.status(d, dns_val, whois_val) is False:
        return {"registered": False, "note": _reg.note(d)}
    return {}


@app.get("/health")
async def health():
    redis_ok = False
    try:
        await get_redis().ping()
        redis_ok = True
    except Exception:
        pass
    return {"status": "ok", "service": "domain-intel", "version": "0.10.0", "redis": redis_ok}


@app.get("/metrics")
async def metrics():
    body, ctype = render_metrics()
    return Response(content=body, media_type=ctype)


@app.get("/lookup/{domain}")
async def lookup(domain: str, wait: int = 0):
    d = _validate(domain)
    t0 = time.time()

    async def dns_fn():
        return await with_timeout("dns", lambda: get_dns_records(d))
    async def ssl_fn():
        return await with_timeout("ssl", lambda: get_ssl_info(d))
    async def whois_fn():
        return await with_timeout("whois", lambda: get_whois(d))
    async def email_fn():
        return await with_timeout("email", lambda: get_email_security(d))

    dns_task = asyncio.ensure_future(_cached("dns", d, dns_fn))
    whois_task = asyncio.ensure_future(_cached("whois", d, whois_fn))

    async def subs_fn():
        # A name with no DNS may not be registered at all: check before the (slow, quota-
        # limited) subdomain search. Registered domains don't wait for WHOIS here.
        try:
            dns_v = (await dns_task)[0]
        except Exception:
            dns_v = None
        if _reg.registrable(d) == d and _reg.dns_empty(dns_v):
            try:
                whois_v = (await whois_task)[0]
            except Exception:
                whois_v = None
            if _reg.status(d, dns_v, whois_v) is False:
                return _reg.skipped_subdomains(), False
        return await _subdomains_value(d, bool(wait))

    results = await asyncio.gather(
        dns_task,
        _cached("ssl", d, ssl_fn),
        whois_task,
        subs_fn(),
        _cached("email", d, email_fn),
        return_exceptions=True,
    )

    def safe(x):
        if isinstance(x, Exception):
            return {"error": f"{type(x).__name__}: {x}"}, False
        return x

    dns_t, ssl_t, whois_t, subs_t, email_t = [safe(r) for r in results]
    registered = _reg.status(d, dns_t[0], whois_t[0])
    extra = _reg.notes(d, registered, whois_t[0])
    if registered is False:
        whois_t = (_reg.tidy_whois(whois_t[0]), whois_t[1])
    if _reg.dns_empty(dns_t[0]):
        ssl_t = (_reg.tidy_ssl(ssl_t[0]), ssl_t[1])

    return JSONResponse(
        {
            "domain": d,
            "registered": registered,
            **extra,
            "elapsed_ms": int((time.time() - t0) * 1000),
            "cached": {
                "dns": dns_t[1], "ssl": ssl_t[1], "whois": whois_t[1],
                "subdomains": subs_t[1], "email_security": email_t[1],
            },
            "dns": _nets.annotate_dns(dns_t[0]),
            "ssl": ssl_t[0],
            "whois": whois_t[0],
            "subdomains": _nets.annotate_subdomains(subs_t[0]),
            "email_security": email_t[0],
        }
    )


@app.get("/domain/{domain}/dns")
async def dns_only(domain: str):
    d = _validate(domain)
    val, _ = await _cached("dns", d, lambda: with_timeout("dns", lambda: get_dns_records(d)))
    if _reg.dns_empty(val):
        extra = await _reg_fields(d, dns_val=val)
        if extra:
            return {**val, **extra}
    return _nets.annotate_dns(val)


@app.get("/domain/{domain}/ssl")
async def ssl_only(domain: str):
    d = _validate(domain)
    val, _ = await _cached("ssl", d, lambda: with_timeout("ssl", lambda: get_ssl_info(d)))
    if isinstance(val, dict) and "error" in val:
        extra = await _reg_fields(d)
        if extra:
            return {**_reg.tidy_ssl(val), **extra}
        try:
            dns_v, _ = await _cached("dns", d, lambda: with_timeout("dns", lambda: get_dns_records(d)))
        except Exception:
            dns_v = None
        if _reg.dns_empty(dns_v):
            return _reg.tidy_ssl(val)
    return val


@app.get("/domain/{domain}/whois")
async def whois_only(domain: str):
    d = _validate(domain)
    val, _ = await _cached("whois", d, lambda: with_timeout("whois", lambda: get_whois(d)))
    if isinstance(val, dict) and _reg.registrable(d) != d:
        return {**val, **_reg.notes(d, None, val)}
    if isinstance(val, dict) and ("error" in val or not (val.get("registrar") or val.get("created"))):
        extra = await _reg_fields(d, whois_val=val)
        if extra:
            return {**_reg.tidy_whois(val), **extra}
        if "error" in val and _reg.registrable(d) != d:
            return {**val, "note": _reg.parent_note(d)}
    return val


SUBS_WAIT_HARD_TIMEOUT = 25.0  # safety net over get_subdomains' internal WAIT_DEADLINE


async def _subdomains_value(d: str, wait: bool):
    """Return (subdomains_value, hit) for the subdomains namespace.

    Fast path (wait=False) uses the normal namespace cache. wait=True returns a
    cached COMPLETE result if one is present, otherwise blocks (up to ~25s) for a
    fuller enumeration and caches it — it never returns a still-enriching snapshot."""
    if not wait:
        return await _cached("subdomains", d, lambda: with_timeout("subdomains", lambda: get_subdomains(d)))
    cached = await get_cached("subdomains", d)
    if isinstance(cached, dict) and not sources_enriching(cached.get("sources_used")):
        CACHE_HITS.labels(namespace="subdomains").inc()
        return cached, True
    CACHE_MISSES.labels(namespace="subdomains").inc()
    val = await asyncio.wait_for(get_subdomains(d, wait=True), timeout=SUBS_WAIT_HARD_TIMEOUT)
    if not (isinstance(val, dict) and "error" in val):
        await set_cached("subdomains", d, val)
    return val, False


@app.get("/domain/{domain}/subdomains")
async def subs_only(domain: str, wait: int = 0):
    d = _validate(domain)
    extra = await _reg_fields(d)
    if extra:
        return {**_reg.skipped_subdomains(), **extra}
    val, _ = await _subdomains_value(d, bool(wait))
    return _nets.annotate_subdomains(val)


@app.get("/domain/{domain}/email-security")
async def email_only(domain: str):
    d = _validate(domain)
    val, _ = await _cached("email", d, lambda: with_timeout("email", lambda: get_email_security(d)))
    if isinstance(val, dict) and not (val.get("spf") or {}).get("present") and not (val.get("dmarc") or {}).get("present"):
        extra = await _reg_fields(d)
        if extra:
            return {**val, **extra}
    return val

# ---------- Sprint G: public demo endpoint ----------
import datetime as _dt
DEMO_DAILY_LIMIT = 5

def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

@app.get("/demo/{domain}")
async def demo_lookup(domain: str, request: Request):
    """Public demo: rate-limited 5 req/IP/day, no auth."""
    d = _validate(domain)
    ip = _client_ip(request)
    today = _dt.datetime.utcnow().strftime("%Y-%m-%d")
    rl_key = f"demo:rl:{ip}:{today}"
    redis = get_redis()
    try:
        count = await redis.incr(rl_key)
        if count == 1:
            await redis.expire(rl_key, 86400)
    except Exception as e:
        log.warning("demo_rl_err err=%s", e)
        count = 1
    if count > DEMO_DAILY_LIMIT:
        ttl = 86400
        try:
            ttl = int(await redis.ttl(rl_key))
        except Exception:
            pass
        return JSONResponse(
            status_code=429,
            content={
                "error": "demo_rate_limit_exceeded",
                "message": f"Demo limit is {DEMO_DAILY_LIMIT} req/IP/day. Subscribe on RapidAPI for full access.",
                "retry_after_seconds": ttl,
                "subscribe_url": "https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default/api/domain-intelligence-api/pricing",
            },
            headers={"Retry-After": str(ttl)},
        )
    dns_t = await _cached("dns", d, lambda: with_timeout("dns", lambda: get_dns_records(d)))
    ssl_t = await _cached("ssl", d, lambda: with_timeout("ssl", lambda: get_ssl_info(d)))
    whois_t = await _cached("whois", d, lambda: with_timeout("whois", lambda: get_whois(d)))
    registered = _reg.status(d, dns_t[0], whois_t[0])
    if registered is False:
        subs_t = (_reg.skipped_subdomains(), False)
    else:
        subs_t = await _cached("subdomains", d, lambda: with_timeout("subdomains", lambda: get_subdomains(d)))
    email_t = await _cached("email", d, lambda: with_timeout("email", lambda: get_email_security(d)))
    if registered is False:
        whois_t = (_reg.tidy_whois(whois_t[0]), whois_t[1])
    if _reg.dns_empty(dns_t[0]):
        ssl_t = (_reg.tidy_ssl(ssl_t[0]), ssl_t[1])
    return {
        "domain": d,
        "registered": registered,
        **_reg.notes(d, registered, whois_t[0]),
        "demo_meta": {
            "requests_used_today": count,
            "daily_limit": DEMO_DAILY_LIMIT,
            "requests_remaining": max(0, DEMO_DAILY_LIMIT - count),
            "note": "Public demo. Subscribe on RapidAPI for more free usage.",
        },
        "dns": _nets.annotate_dns(dns_t[0]),
        "ssl": ssl_t[0],
        "whois": whois_t[0],
        "subdomains": _nets.annotate_subdomains(subs_t[0]),
        "email_security": email_t[0],
    }



# ---------- Sprint H+: cache-only demo preview (landing page auto-load) ----------
# Whitelisted, never counts against rate limit, serves only what's already cached.
# Cron at /agent/services/domain-intel/warm-demo-rotation.sh keeps these warm.
DEMO_ROTATION = ["stripe.com", "github.com", "openai.com", "cloudflare.com", "vercel.com"]

@app.get("/demo-preview/{domain}")
async def demo_preview(domain: str):
    """Cache-only preview for landing-page auto-load. Whitelisted. No upstream calls,
    no rate-limit accounting. Missing namespaces are returned as null."""
    from app.cache import get_cached
    d = _validate(domain)
    if d not in DEMO_ROTATION:
        return JSONResponse(status_code=404, content={"error": "not_in_rotation"})
    dns = await get_cached("dns", d)
    ssl_ = await get_cached("ssl", d)
    whois_ = await get_cached("whois", d)
    subs = await get_cached("subdomains", d)
    email = await get_cached("email", d)
    return {
        "domain": d,
        "preview": True,
        "note": "Cached preview \u2014 try the demo above for any domain.",
        "dns": _nets.annotate_dns(dns),
        "ssl": ssl_,
        "whois": whois_,
        "subdomains": _nets.annotate_subdomains(subs),
        "email_security": email,
    }


@app.get("/demo-preview-rotation")
async def demo_preview_rotation():
    """Return the rotation list so the landing JS can sync deterministically."""
    return {"domains": DEMO_ROTATION}

# ---------- Sprint H: SEO-friendly HTML report endpoint ----------
from app.seed_domains import SITEMAP_DOMAINS


@app.api_route("/reports", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def reports_index():
    """SEO-indexable directory hub listing all SITEMAP_DOMAINS. No auth, 24h Redis cache."""
    html = await render_reports_index_cached()
    return HTMLResponse(content=html)


REPORT_REFRESH_DAILY_LIMIT = 3  # Per-IP cap on the ?refresh=1 escape hatch.


@app.api_route("/report/{domain}", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def report(domain: str, request: Request, refresh: int = 0):
    """SEO-indexable HTML domain intelligence report. No auth, page-level cached.

    Query params:
      refresh=1 — bypass HTML + per-namespace caches and re-fetch from upstream.
                  Rate-limited to REPORT_REFRESH_DAILY_LIMIT requests per IP per day.
                  Silently degrades to a normal (cached) load if the limit is hit,
                  so a hammered refresh button never breaks the page.
    """
    d = _validate(domain)
    force_refresh = False
    if refresh and request.method == "GET":
        ip = _client_ip(request)
        today = _dt.datetime.utcnow().strftime("%Y-%m-%d")
        rl_key = f"report:refresh:rl:{ip}:{today}"
        redis = get_redis()
        try:
            count = await redis.incr(rl_key)
            if count == 1:
                await redis.expire(rl_key, 86400)
        except Exception as e:
            log.warning("refresh_rl_err err=%s", e)
            count = 1
        if count <= REPORT_REFRESH_DAILY_LIMIT:
            force_refresh = True
            log.info("report_refresh domain=%s ip=%s count=%d", d, ip, count)
        else:
            log.info("report_refresh_rl_exceeded domain=%s ip=%s count=%d", d, ip, count)
    html = await render_report_cached(d, force_refresh=force_refresh)
    return HTMLResponse(content=html)


@app.api_route("/sitemap.xml", methods=["GET", "HEAD"], response_class=Response)
async def sitemap():
    """XML sitemap listing the landing page + all seed domain reports."""
    today = _dt.datetime.utcnow().strftime("%Y-%m-%d")
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">')
    # Landing page (highest priority)
    lines.append('  <url>')
    lines.append('    <loc>https://oti-labs.com/domain-intelligence-api</loc>')
    lines.append(f'    <lastmod>{today}</lastmod>')
    lines.append('    <changefreq>weekly</changefreq>')
    lines.append('    <priority>1.0</priority>')
    lines.append('  </url>')
    # Reports directory hub (high priority, links to all reports)
    lines.append('  <url>')
    lines.append('    <loc>https://oti-labs.com/reports</loc>')
    lines.append(f'    <lastmod>{today}</lastmod>')
    lines.append('    <changefreq>weekly</changefreq>')
    lines.append('    <priority>0.9</priority>')
    lines.append('  </url>')
    # Domain lookup tool (high-leverage SEO target — same priority as landing)
    lines.append("  <url>")
    lines.append("    <loc>https://oti-labs.com/lookup</loc>")
    lines.append(f"    <lastmod>{today}</lastmod>")
    lines.append("    <changefreq>weekly</changefreq>")
    lines.append("    <priority>1.0</priority>")
    lines.append("  </url>")
    # Endpoint landing pages (high priority — buyer-intent SEO targets)
    for slug in ("whois-api", "dns-lookup-api", "ssl-certificate-api", "subdomain-enumeration-api", "email-security-api"):
        lines.append("  <url>")
        lines.append(f"    <loc>https://oti-labs.com/{slug}</loc>")
        lines.append(f"    <lastmod>{today}</lastmod>")
        lines.append("    <changefreq>weekly</changefreq>")
        lines.append("    <priority>0.95</priority>")
        lines.append("  </url>")
    # Report pages
    for d in SITEMAP_DOMAINS:
        lines.append('  <url>')
        lines.append(f'    <loc>https://oti-labs.com/report/{d}</loc>')
        lines.append(f'    <lastmod>{today}</lastmod>')
        lines.append('    <changefreq>weekly</changefreq>')
        lines.append('    <priority>0.7</priority>')
        lines.append('  </url>')
    lines.append('</urlset>')
    return Response(content="\n".join(lines), media_type="application/xml")


@app.api_route("/robots.txt", methods=["GET", "HEAD"], response_class=Response)
async def robots():
    """Robots.txt — allow all crawlers, point at the sitemap, disallow internal endpoints."""
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /metrics\n"
        "Disallow: /demo/\n"
        "\n"
        "Sitemap: https://oti-labs.com/sitemap.xml\n"
    )
    return Response(content=body, media_type="text/plain")
