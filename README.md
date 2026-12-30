# Domain Intelligence API

[![Live](https://img.shields.io/badge/API-live-brightgreen)](https://oti-labs.com/domain-intelligence-api)
[![RapidAPI](https://img.shields.io/badge/RapidAPI-listed-2196f3)](https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default/api/domain-intelligence-api)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](#self-hosting)

> WHOIS/RDAP, DNS, SSL/TLS, subdomains and email security (SPF, DMARC, DKIM) for any domain, in one REST call.

A FastAPI service that runs the five lookups in parallel and returns one JSON object. Built and run in production by [Osiris Technical Institute](https://oti-labs.com).

- **Website and live demo:** <https://oti-labs.com/domain-intelligence-api>
- **Free web report for any domain:** `https://oti-labs.com/report/{domain}`, e.g. <https://oti-labs.com/report/stripe.com>
- **API keys and pricing:** <https://oti-labs.com/domain-intelligence-api#pricing> (free OTI Labs key, free RapidAPI key, prepaid credits, monthly RapidAPI plans, bulk lists on Apify)
- **Check a list without code:** <https://oti-labs.com/bulk-domain-lookup> (paste or upload domains, download a spreadsheet; 25 at a time without a key, more with one)
- **Free API key by email:** <https://oti-labs.com/free-api-key> (1,000 requests a month, no card, no marketplace account)
- **OpenAPI spec:** [`rapidapi/openapi.json`](rapidapi/openapi.json)

---

## Try it (no key needed)

The public demo returns the full aggregate result, limited to 5 requests per IP per day:

```bash
curl -s https://oti-labs.com/demo/example.com | jq
```

## Use it

There are two kinds of key. Both work on every endpoint and return the same JSON.

- **OTI Labs key** (`oti_...`): free with 1,000 requests a month at <https://oti-labs.com/free-api-key> (just an email), and prepaid credits can be added to it. Call `https://oti-labs.com` on the same paths and send the key as `X-OTI-Key` (or `Authorization: Bearer oti_...`).
- **RapidAPI key:** free plan with 1,000 requests a month, or a monthly plan. Call `domain-intelligence-api.p.rapidapi.com`.

With an OTI Labs key, each successful call uses one of the month's free requests first (they renew on the 1st, UTC), then one prepaid credit. Failed calls are free, and so is an answer with nothing in it but an `error`. Responses carry `X-Credits-Remaining`, plus `X-Free-Remaining` and `X-Free-Renews` on keys with a free allowance. Check a key at <https://oti-labs.com/my-key>.

### With an OTI Labs key

```bash
curl -s "https://oti-labs.com/lookup/example.com" -H "X-OTI-Key: YOUR_OTI_KEY"
```

```python
import requests

r = requests.get("https://oti-labs.com/lookup/example.com",
                 headers={"X-OTI-Key": "YOUR_OTI_KEY"}, timeout=30)
print(r.headers.get("X-Credits-Remaining"), r.json()["whois"]["registrar"])
```

Each successful call uses one credit, and responses carry an `X-Credits-Remaining` header. Failed calls, and answers with nothing in them but an `error`, use none. A key with no credits left gets `402`; an unknown or revoked key gets `401`. Keys are limited to 120 requests a minute.

### With a RapidAPI key

```bash
curl -s "https://domain-intelligence-api.p.rapidapi.com/lookup/example.com" \
  -H "X-RapidAPI-Host: domain-intelligence-api.p.rapidapi.com" \
  -H "X-RapidAPI-Key: YOUR_RAPIDAPI_KEY"
```

```python
import requests

r = requests.get(
    "https://domain-intelligence-api.p.rapidapi.com/lookup/example.com",
    headers={
        "X-RapidAPI-Host": "domain-intelligence-api.p.rapidapi.com",
        "X-RapidAPI-Key": "YOUR_RAPIDAPI_KEY",
    },
    timeout=30,
)
data = r.json()
print(data["whois"]["registrar"], data["ssl"]["days_until_expiry"], data["subdomains"]["count"])
```

```javascript
// Node 18+ (built-in fetch)
const res = await fetch("https://domain-intelligence-api.p.rapidapi.com/lookup/example.com", {
  headers: {
    "X-RapidAPI-Host": "domain-intelligence-api.p.rapidapi.com",
    "X-RapidAPI-Key": "YOUR_RAPIDAPI_KEY",
  },
});
const data = await res.json();
```

---

## MCP server

AI agents and assistants can use the API as tools through the hosted MCP server at `https://oti-labs.com/mcp` (Streamable HTTP, registry name `com.oti-labs/domain-intelligence`). No key is needed for the first 1,000 lookups a month per IP. After that, send an API key: an OTI Labs key as `X-OTI-Key` ([free by email](https://oti-labs.com/free-api-key), 1,000 lookups a month), or a RapidAPI key as `X-RapidAPI-Key` (its free plan also adds 1,000 a month). Either also works as `Authorization: Bearer`.

In Claude (web, desktop and mobile), add it in one click from the [Claude directory](https://claude.ai/directory/connectors/oti-labs-domain-intelligence). In Claude Code:

```bash
claude mcp add --transport http domain-intelligence https://oti-labs.com/mcp
```

Tools: `domain_lookup`, `whois_lookup`, `dns_records`, `ssl_certificate`, `subdomains`, `email_security`, and `check_usage` (lookups left and when they reset; doesn't use a lookup). Setup for Grok Build (formerly Cursor), VS Code, Devin Desktop (formerly Windsurf) and Claude Desktop is in [`mcp/README.md`](mcp/README.md).

---

## Endpoints

| Method | Path | Returns |
|--------|------|---------|
| `GET` | `/lookup/{domain}` | All five sections below, fetched in parallel. Supports `?wait=1`. |
| `GET` | `/domain/{domain}/whois` | Registrar, registration/update/expiry dates, nameservers, status codes, DNSSEC (`dnssec`), the registrar's abuse contact (`abuse_email`, `abuse_phone`), registry handle, `_source`. A hostname gets its registered domain's record (`registered_domain`) |
| `GET` | `/domain/{domain}/dns` | A, AAAA, MX, TXT, NS, CAA and SOA records (CNAME and PTR are not returned), plus `networks`: the ASN and organisation behind each A/AAAA address |
| `GET` | `/domain/{domain}/ssl` | Live TLS handshake: issuer, subject, validity dates, `days_until_expiry`, serial number, every SAN, signature algorithm |
| `GET` | `/domain/{domain}/subdomains` | Subdomains from CT logs, passive DNS and DNS brute-force, with live hosts (IP and network) separated from historical names. Supports `?wait=1`. |
| `GET` | `/domain/{domain}/email-security` | SPF and DMARC presence and records, the DMARC policy that applies (inherited from the registered domain for a hostname without its own record), plus DKIM keys found by probing 29 common selectors |

Pass the bare hostname as the path parameter (no scheme, no path). Punycode (`xn--`) domains work. An invalid domain returns `400 {"detail": "invalid domain"}`.

`/lookup` returns `domain`, `report_url`, `registered`, `elapsed_ms`, `cached` (which sections came from cache) and the five sections `dns`, `ssl`, `whois`, `subdomains`, `email_security`. If one section fails, it comes back as an object with an `error` field and the rest of the response is unaffected. `registered` is `false` only when the registry has no record of the domain and it has no DNS records (a `note` then says so and the subdomain search is skipped), `true` when WHOIS or DNS shows it exists, and `null` when that can't be told (a rate-limited registry, or a hostname below a registered domain, which has no registration of its own: its `whois` section is the registered domain's record and the `note` says so). The single-section endpoints add `registered: false` and the same `note` when the domain isn't registered, so a not-registered answer looks the same everywhere. Full response schemas and real examples are in the [OpenAPI spec](rapidapi/openapi.json).

`report_url` is a link to the same result as a free web page, `https://oti-labs.com/report/{domain}`. The hosted REST API (oti-labs.com and RapidAPI) adds it to every answer about a domain: `/lookup`, each `/domain/{domain}/...` endpoint and `/demo`. The MCP tools leave it out for now. A self-hosted copy has no report pages, so it doesn't add it.

---

## How each lookup works

**WHOIS: 4-tier fallback.** The response's `_source` field names the tier that answered.
1. IANA RDAP bootstrap, then the TLD's own RDAP server (bootstrap cached 24 h)
2. Fixed RDAP base URLs for 23 common TLDs, where they differ from the bootstrap's
3. `rdap.org` universal redirect, only if the IANA bootstrap can't be loaded (it redirects from the same data)
4. Port-43 socket WHOIS with 53 TLD-specific servers (gTLDs that still run one plus many ccTLDs without RDAP, such as .fr, .nl, .au, .ca, .jp, .ru, .cn, .br, .it, .tr and .edu). For an unmapped TLD the client asks `whois.iana.org` and follows its referral. The parser reads "Key: value" lines, block layouts (values indented under a heading) and JPRS "[Key] value" lines; contact blocks are skipped.

Not every registry can be read. .es (answers WHOIS only from addresses the registry has authorised), .gr (no public WHOIS server) and .hu (no registration data over WHOIS) return an `error` whose `attempts` say why. .ch, .li, .info, .app and .dev come from RDAP only. The .ie registry allows about 200 WHOIS queries a day from one address: .ie answers are cached 24 hours, and past the limit .ie lookups come back without registration data for up to a day. A short "daily limit" or "not permitted" answer is treated as a refusal, never as "no such domain".

Each registry is asked at most once per lookup. Requests to any one registry are capped at two at a time and spaced 0.3 s apart (per worker), and a registry that answers 429 or 5xx, times out or won't connect is skipped for 30 seconds in favour of port 43. The whole chain stops at 7.5 s.

Registrant contact details are not returned. Some registries (for example .uk and .nl) redact most fields by policy.

**Hostnames.** A name below a registered domain (`mail.example.com`) has no registration of its own, so `/whois` returns the registered domain's record with `registered_domain` and a `note`. The registered domain comes from the Public Suffix List (ICANN section), read from `PSL_FILE` or `/usr/share/publicsuffix/public_suffix_list.dat` (Debian/Ubuntu package `publicsuffix`); without it a short built-in list of two-part suffixes is used.

**DNS.** The seven record types are resolved in parallel through the server's resolver, each with a 3 s limit. Each type is an array of strings, empty when the domain has none.

**Networks.** `dns.networks` maps each A and AAAA address to the network that announces it (`asn`, `as_name`, `network`), and live subdomain hosts carry the same three fields. It's the hosting, cloud or CDN operator, not a location. The data is iptoasn.com's public-domain IP-to-ASN table, built into a local SQLite file by `python3 -m app.networks update` (an 11 MB download, only when the file has changed; run it daily). Lookups are local, so they add no outside call. Without the file the fields are simply absent.

**SSL.** A direct TLS handshake on port 443 with a 5 s socket timeout, no third-party scanner. The certificate is returned even if it is expired, self-signed or issued for another name, so you see what is actually deployed. `signature_algorithm` is a name such as `ecdsa-with-SHA384`.

**Subdomains.**
- **Sources, run concurrently:** THC (`ip.thc.org`, passive DNS, read page by page; on very large domains the paging continues in the background, up to 50,000 names, and stops early when THC's per-IP allowance runs low); RapidDNS (passive DNS); history (every name this server found for the domain before, kept in SQLite and checked again); and DNS brute-force with a 773-name base wordlist plus words learned from earlier results, resolving A and CNAME. Cert Spotter (certificate transparency) joins when `CERTSPOTTER_API_KEY` is set (free plan: 10 queries an hour, kept for API callers and people). Each HTTP source has a 2.5 s connect timeout so an unreachable host fails fast.
- **Background steps:** names from the TLS certificates of up to 40 live hosts, and checked variations of the names found (for example numbered hosts).
- **Optional sources, off by default:** crt.sh, hackertarget, VirusTotal, subfinder and OTX are still in the code but run only when named in `SUBDOMAINS_EXTRA_SOURCES`, for self-hosters whose use fits each source's terms (crt.sh and VirusTotal's public API are for non-commercial use).
- **Resolvers:** 8 public anycast resolvers by default. Set `SUBDOMAINS_RESOLVERS` and `SUBDOMAINS_RESOLVER_PORT` to use a local recursive resolver; if it stops answering, the public resolvers are used for 5 minutes.
- **Wildcard detection:** random labels are resolved under the domain and each busy sub-zone. Where they answer, brute-force is skipped and names whose answer matches the catch-all don't count as live; the passive sources still run.
- **Fast by default:** the response comes back after a ~3 s soft deadline. Slow sources keep running in the background and write the fuller result into the cache. `?wait=1` waits for every source instead, up to 22 s; a source still running then is marked `enriching` in `sources_used` and finishes in the background.
- **Live vs historical:** a background pass resolves every discovered name (wildcard-aware) and adds `live`, a list of `{host, ip, asn, as_name, network}` for names that resolve now (`ip` is an IP or a CNAME target; the network fields are null for a CNAME target), and `live_count`. `subdomains` is ordered live-first. On a domain's first lookup this pass finishes after the response, so `live` appears in the cached result shortly after; until then `live_count` is null and `sources_used` includes `liveness: enriching`.
- **Noise filtering:** large shared-infrastructure subtrees (for example `*.ns.cloudflare.com`) are collapsed into `pools` with a few representatives kept. DKIM/DMARC records and invalid hostnames are dropped.
- **Output:** up to 2,000 names per response; `count` is always the full total. `sources_used` gives each source's status (`N found`, `enriching`, `rate-limited`, `unavailable`, `skipped`). `warnings` appears only when fewer than 20 names were found and some sources failed.

No tool finds every subdomain; hosts that never appear in public data can't be discovered passively.

**Email security.** SPF from the domain's TXT records, DMARC from `_dmarc.{domain}`, and DKIM by probing 29 selectors used by Google Workspace, Microsoft 365, Mailchimp, SendGrid, Postmark, Mandrill, Klaviyo, Mailgun and generic names. A selector counts as found only if its record has a public key: an empty `p=` (a revoked key) and answers from a `*._domainkey` wildcard are not counted, and the `note` says when either occurs. Records are returned raw, and `dmarc.policy` gives the policy that applies. A hostname with no DMARC record of its own is covered by its registered domain's record (RFC 7489: its `sp=` policy if set, otherwise `p=`): `dmarc.present` stays `false`, `dmarc.inherited_from` names that domain and `dmarc.inherited_records` holds its record. SPF is never inherited. Custom or hash-based DKIM selectors (for example Amazon SES) can't be discovered this way. BIMI, MTA-STS and blocklist checks are not included.

**Timeouts.** Each section has an overall limit: DNS 5 s, WHOIS 8 s, SSL 8 s, subdomains 10 s, email 6 s. A section that times out returns `{"error": "timeout", ...}`.

## Caching

Successful results are cached in Redis per section. Failed lookups are not cached.

| Section | TTL |
|---------|-----|
| DNS | 5 min |
| WHOIS | 1 hour |
| SSL | 6 hours |
| Subdomains | 24 hours |
| Email security | 1 hour |

## Pricing

Every option includes every endpoint. All options: <https://oti-labs.com/domain-intelligence-api#pricing>

**Free:** an [OTI Labs key by email](https://oti-labs.com/free-api-key) (1,000 requests a month), or a RapidAPI key on the BASIC plan (1,000 requests a month), 1,000 keyless MCP lookups a month, and unlimited web reports at `https://oti-labs.com/report/{domain}`.

**Prepaid credits (OTI Labs key):** no subscription, credits don't expire, one key for the REST API and the MCP server. Buy with the same email as a free key and the credits are added to it. Sold through Polar, which handles payment and sales tax.

| Pack | Price | Per 1,000 requests |
|------|-------|--------------------|
| 25,000 credits | $5 | $0.20 |
| 50,000 credits | $10 | $0.20 |
| 150,000 credits | $25 | $0.17 |
| 1,000,000 credits | $100 | $0.10 |

Or pick any amount from $5; the [pricing page](https://oti-labs.com/domain-intelligence-api#pricing) shows how many credits it buys.

**Bulk lists on Apify:** paste a list of domains and pay per domain checked: [Domain Enrichment](https://apify.com/otilabs/domain-enrichment) ($3 per 1,000), [WHOIS & Domain Age](https://apify.com/otilabs/whois-domain-age) and [Email Security Audit](https://apify.com/otilabs/email-security-audit) ($1.50 per 1,000).

**Monthly plans on RapidAPI:**

| Plan | Price | Requests / month | Rate limit | Overage |
|------|-------|------------------|------------|---------|
| **BASIC** | Free | 1,000 (hard limit) | 10 / min | none |
| **PRO** | $9.99/mo | 50,000 | 60 / min | $0.0005 / request |
| **ULTRA** | $39.99/mo | 500,000 | 300 / min | $0.0002 / request |
| **MEGA** | $149.99/mo | 5,000,000 | 1,000 / min | $0.0001 / request |

Cached responses count toward the quota like fresh ones. RapidAPI also applies its own bandwidth fee above 10 GB a month. Subscribe on the [RapidAPI pricing page](https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default/api/domain-intelligence-api/pricing).

---

## Self-hosting

```bash
git clone https://github.com/osiris-technical-institute/domain-intelligence-api.git
cd domain-intelligence-api
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Needs Redis; the default is `redis://127.0.0.1:6379/0`. Put Caddy or nginx in front for TLS. OTI Labs keys and credits, the web reports and `report_url` belong to the hosted service and aren't part of this repo; a self-hosted copy is protected by `RAPIDAPI_PROXY_SECRET` (or left open). The included [`domain-intel.service`](domain-intel.service) is the systemd unit used in production.

| Variable | Purpose |
|----------|---------|
| `REDIS_URL` | Redis connection URL |
| `RAPIDAPI_PROXY_SECRET` | If set, every non-public route requires a matching `X-RapidAPI-Proxy-Secret` header and returns `401` otherwise. Public routes: `/health`, `/metrics`, `/docs`, `/demo/*`, `/demo-preview/*`, `/report/*`, `/reports`, `/sitemap.xml`, `/robots.txt`. |
| `IP2ASN_DB` | Where the network data file is kept (default `data/ip2asn.db`); build or refresh it with `python3 -m app.networks update` |
| `PSL_FILE` | Public Suffix List file (default `/usr/share/publicsuffix/public_suffix_list.dat`) |
| `CERTSPOTTER_API_KEY` | Cert Spotter account key; turns on the certificate transparency subdomain source |
| `SUBDOMAINS_EXTRA_SOURCES` | Comma list of optional subdomain sources to turn on (`crtsh`, `hackertarget`, `virustotal` with `VT_API_KEY`, `subfinder` with `SUBFINDER_BIN`, `otx` with `OTX_API_KEY`) |
| `SUBDOMAINS_RESOLVERS`, `SUBDOMAINS_RESOLVER_PORT` | DNS resolvers for brute-force and live checks (default: 8 public resolvers) |
| `SUBDOMAINS_HISTORY_DB` | Where the subdomain history is kept (default `data/subdomain_history.db`; `off` turns it off) |
| `SUBDOMAINS_WAIT_DEADLINE` | How long `wait=True` waits for slow subdomain sources (default 20 s) |
| `SUBDOMAINS_WAIT_CAP` | Total time `?wait=1` waits for sources before returning what has finished (default 22 s, under the 25 s request timeout) |
| `SUBDOMAINS_LIVENESS_BUDGET`, `SUBDOMAINS_LIVENESS_BUDGET_LOCAL`, `SUBDOMAINS_LIVE_CAP` | Max names resolved in the liveness pass (5,000 on public resolvers, 30,000 on a local resolver) and max live hosts returned (2,000) |

## Repo layout

```
app/
  main.py             Routes, auth middleware, demo endpoint
  cache.py            Redis cache (per-section TTLs, .ie WHOIS 24 h; errors are not cached)
  dns_lookup.py       A, AAAA, MX, TXT, NS, CAA, SOA
  whois_lookup.py     IANA bootstrap -> 23 RDAP servers -> port-43 WHOIS (53 servers + IANA referral), paced per registry
  ssl_lookup.py       Live TLS handshake
  subdomains.py       passive DNS (THC, RapidDNS), history, DNS brute-force, liveness, wildcard filter, pools
  email_security.py   SPF, DMARC (with the registered domain's policy for hostnames), DKIM (29 selectors)
  registration.py     Registered / not registered, registrable domain (Public Suffix List), notes
  networks.py         Network (ASN) behind each address, from iptoasn.com data
  report.py           HTML report pages (/report/{domain}, /reports)
  seed_domains.py     Domains listed in the sitemap and /reports
  templates/          Jinja2 templates for the report pages
  metrics.py          Prometheus metrics (/metrics)
  logging_config.py   JSON logging
  timeouts.py         Per-section timeouts
mcp/
  server.py           MCP server (keyless quota, RapidAPI keys and OTI Labs keys)
  server.json         MCP Registry entry
glama.json            Glama listing maintainers
rapidapi/
  openapi.json        OpenAPI 3.1 spec
  terms.md            Terms of use
domain-intel.service  systemd unit
requirements.txt      Python dependencies
```

## Terms of use

[`rapidapi/terms.md`](rapidapi/terms.md)

## License

[MIT](LICENSE). Copyright (c) 2026 Osiris Technical Institute.
