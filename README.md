# OTI Labs Domain Intelligence API

[![API: live](https://img.shields.io/badge/API-live-brightgreen)](https://oti-labs.com/domain-intelligence-api)
[![Free key: 1,000 lookups a month](https://img.shields.io/badge/free_key-1%2C000_lookups%2Fmonth-2ea44f)](https://oti-labs.com/free-api-key)
[![MCP Registry: com.oti-labs/domain-intelligence](https://img.shields.io/badge/MCP_Registry-com.oti--labs%2Fdomain--intelligence-2196f3)](https://oti-labs.com/mcp-server)

> WHOIS/RDAP, DNS, SSL, subdomains and email security (SPF, DMARC, DKIM) for any domain, in one call.

**[Get a free key](https://oti-labs.com/free-api-key)**: 1,000 lookups a month, just an email, no card. There is nothing to install or run.

One key works on the REST API, the MCP server for AI agents, the n8n node and [bulk lists](https://oti-labs.com/bulk-domain-lookup).

- **See a result first:** <https://oti-labs.com/report/github.com> is a full report as a web page. Any domain works, with no sign-up.
- **Use it in Claude:** add it from the [Claude directory](https://claude.ai/directory/connectors/oti-labs-domain-intelligence), no key needed to start.
- **Try calls in the browser:** the [API docs](https://oti-labs.com/docs) list every endpoint and field.
- **Prices:** free to start, then from $5 for 25,000 lookups, no subscription. [All options](#pricing).

This repository holds the MCP server, the Claude plugin, the OpenAPI spec and this reference. The API itself is a hosted service.

---

## Your first lookup

```bash
curl -s "https://oti-labs.com/lookup/github.com" -H "X-OTI-Key: YOUR_OTI_KEY"
```

A shortened answer (30 December 2026):

```json
{
  "domain": "github.com",
  "registered": true,
  "whois": {
    "registrar": "MarkMonitor Inc.",
    "created": "2007-10-09T18:20:50Z",
    "expires": "2028-10-09T18:20:50Z"
  },
  "dns": {
    "A": ["140.82.114.4"],
    "MX": ["0 github-com.mail.protection.outlook.com."],
    "networks": {
      "140.82.114.4": { "asn": 36459, "as_name": "GITHUB", "network": "GitHub, Inc." }
    }
  },
  "ssl": {
    "issuer": "CN=YE2,O=Let's Encrypt,C=US",
    "valid_to": "2027-03-27T23:42:09+00:00",
    "days_until_expiry": 87
  },
  "subdomains": {
    "count": 4279,
    "live_count": 349,
    "live": [
      { "host": "accelerator.github.com", "ip": "185.199.108.153", "asn": 54113, "as_name": "FASTLY", "network": "Fastly, Inc." }
    ]
  },
  "email_security": {
    "spf": { "present": true },
    "dmarc": { "present": true, "policy": "quarantine" }
  },
  "report_url": "https://oti-labs.com/report/github.com"
}
```

**Python**

```python
import requests

r = requests.get("https://oti-labs.com/lookup/github.com",
                 headers={"X-OTI-Key": "YOUR_OTI_KEY"}, timeout=30)
data = r.json()
print(data["whois"].get("registrar"), data["ssl"].get("days_until_expiry"), data["subdomains"].get("count"))
```

**JavaScript** (Node 18+)

```javascript
const res = await fetch("https://oti-labs.com/lookup/github.com", {
  headers: { "X-OTI-Key": "YOUR_OTI_KEY" },
});
const data = await res.json();
```

**No key yet?** The demo returns the full result, 5 requests per IP a day:

```bash
curl -s https://oti-labs.com/demo/example.com
```

## Use it from an AI agent (MCP)

The hosted MCP server is at `https://oti-labs.com/mcp` (Streamable HTTP, registry name `com.oti-labs/domain-intelligence`). In Claude Code:

```bash
claude mcp add --transport http domain-intelligence https://oti-labs.com/mcp --header "X-OTI-Key: YOUR_OTI_KEY"
```

Leave out the header to try it without a key: the first 1,000 lookups a month per IP are free.

Tools: `domain_lookup`, `whois_lookup`, `dns_records`, `ssl_certificate`, `subdomains`, `email_security`, and `check_usage` (lookups left and when they reset; doesn't use a lookup). Setup for Grok Build (formerly Cursor), VS Code, Devin Desktop (formerly Windsurf) and Claude Desktop is in [`mcp/README.md`](mcp/README.md). The Claude plugin, which adds ready-made skills, is in [`claude-plugin/`](claude-plugin/README.md).

## Use it in tools you already have

- **n8n:** the community node [`@oti-labs/n8n-nodes-otilabs`](https://www.npmjs.com/package/@oti-labs/n8n-nodes-otilabs)
- **MISP:** the `otilabs` expansion module in [misp-modules](https://github.com/MISP/misp-modules)
- **bbot** and **theHarvester:** the `otilabs` source in [bbot](https://github.com/blacklanternsecurity/bbot) and [theHarvester](https://github.com/laramies/theHarvester)
- **A spreadsheet:** paste or upload a list on the [bulk lookup page](https://oti-labs.com/bulk-domain-lookup) and download Excel or CSV. 25 domains at a time without a key, more with one.
- **Alerts:** [domain monitoring](https://oti-labs.com/domain-monitoring) checks a domain every day and tells you what changed. Free for one domain.

---

## Pricing

Every option includes every endpoint. Full comparison: <https://oti-labs.com/domain-intelligence-api#pricing>

**Free:** an [OTI Labs key by email](https://oti-labs.com/free-api-key) with 1,000 requests a month, 1,000 MCP lookups a month without a key, and web reports with no limit.

**Prepaid credits:** added to the same key. No subscription, and credits don't expire. Sold through Polar, which handles payment and sales tax.

| Pack | Price | Per 1,000 requests |
|------|-------|--------------------|
| 25,000 credits | $5 | $0.20 |
| 50,000 credits | $10 | $0.20 |
| 150,000 credits | $25 | $0.17 |
| 1,000,000 credits | $100 | $0.10 |

Or pick any amount from $5. For more volume than the packs cover, email support@oti-labs.com.

**Monthly plans on RapidAPI:**

| Plan | Price | Requests / month | Rate limit | Overage |
|------|-------|------------------|------------|---------|
| **BASIC** | Free | 1,000 (hard limit) | 10 / min | none |
| **PRO** | $9.99/mo | 50,000 | 60 / min | $0.0005 / request |
| **ULTRA** | $39.99/mo | 500,000 | 300 / min | $0.0002 / request |
| **MEGA** | $149.99/mo | 5,000,000 | 1,000 / min | $0.0001 / request |

Cached responses count toward the quota like fresh ones. RapidAPI also applies its own bandwidth fee above 10 GB a month. Subscribe on the [RapidAPI pricing page](https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default/api/domain-intelligence-api/pricing).

**Lists on Apify, paid per domain:** [Domain Enrichment](https://apify.com/otilabs/domain-enrichment) ($3 per 1,000), [WHOIS & Domain Age](https://apify.com/otilabs/whois-domain-age) and [Email Security Audit](https://apify.com/otilabs/email-security-audit) ($1.50 per 1,000).

---

## Reference

### Keys and limits

- **OTI Labs key** (`oti_...`): call `https://oti-labs.com` and send the key as `X-OTI-Key`, or as `Authorization: Bearer oti_...`. Keys are limited to 120 requests a minute.
- **RapidAPI key:** call `https://domain-intelligence-api.p.rapidapi.com` on the same paths, with `X-RapidAPI-Host: domain-intelligence-api.p.rapidapi.com` and `X-RapidAPI-Key`. The JSON is the same.

With an OTI Labs key, each successful call uses one of the month's free requests first (they renew on the 1st, UTC), then one prepaid credit. Failed calls are free, and so is an answer with nothing in it but an `error`. Responses carry `X-Credits-Remaining`, plus `X-Free-Remaining` and `X-Free-Renews` on keys with a free allowance. Check a key at <https://oti-labs.com/my-key>.

| Status | Meaning |
|--------|---------|
| `400` | Not a valid domain |
| `401` | Unknown or revoked key |
| `402` | No lookups left on the key |
| `429` | Too many requests in a minute; wait for `Retry-After` seconds |

### Endpoints

| Method | Path | Returns |
|--------|------|---------|
| `GET` | `/lookup/{domain}` | All five sections below, fetched in parallel. Supports `?wait=1`. |
| `GET` | `/domain/{domain}/whois` | Registrar, registration/update/expiry dates, nameservers, status codes, DNSSEC (`dnssec`), the registrar's abuse contact (`abuse_email`, `abuse_phone`), registry handle, `_source`. A hostname gets its registered domain's record (`registered_domain`) |
| `GET` | `/domain/{domain}/dns` | A, AAAA, MX, TXT, NS, CAA and SOA records (CNAME and PTR are not returned), plus `networks`: the ASN and organisation behind each A/AAAA address |
| `GET` | `/domain/{domain}/ssl` | Live TLS handshake: issuer, subject, validity dates, `days_until_expiry`, serial number, every SAN, signature algorithm |
| `GET` | `/domain/{domain}/subdomains` | Subdomains from CT logs, passive DNS and DNS brute-force, with live hosts (IP and network) separated from historical names. Supports `?wait=1`. |
| `GET` | `/domain/{domain}/email-security` | SPF and DMARC presence and records, the DMARC policy that applies (inherited from the registered domain for a hostname without its own record), plus DKIM keys found by probing 29 common selectors |

Pass the bare hostname (no scheme, no path). Punycode (`xn--`) domains work.

`/lookup` returns `domain`, `report_url`, `registered`, `elapsed_ms`, `cached` (which sections came from cache) and the five sections `dns`, `ssl`, `whois`, `subdomains`, `email_security`. If one section fails, it comes back as an object with an `error` field and the rest of the response is unaffected.

`registered` is `false` only when the registry has no record of the domain and it has no DNS records (a `note` then says so and the subdomain search is skipped), `true` when WHOIS or DNS shows it exists, and `null` when that can't be told. The single-section endpoints add `registered: false` and the same `note` when the domain isn't registered.

`report_url` links to the same result as a free web page. The REST API adds it to every answer about a domain; the MCP tools leave it out for now.

Full response schemas and real examples are in the [API docs](https://oti-labs.com/docs) and the [OpenAPI spec](rapidapi/openapi.json), also at <https://oti-labs.com/openapi.json>.

### What to expect from each lookup

**WHOIS.** RDAP first, then port-43 WHOIS for registries without RDAP, such as .fr, .nl, .au, .ca, .jp, .cn, .br, .it and .edu. `_source` names what answered. Not every registry can be read: .es, .gr and .hu return an `error` whose `attempts` say why, and .ie allows about 200 queries a day, so past that its lookups come back without registration data for up to a day. Registrant contact details are not returned, and some registries (for example .uk and .nl) hide most fields by policy.

**Hostnames.** `mail.example.com` has no registration of its own, so `/whois` returns the registered domain's record, with `registered_domain` and a `note`.

**DNS and networks.** Each record type is an array of strings, empty when the domain has none. `dns.networks` names the network that announces each address (`asn`, `as_name`, `network`): the hosting, cloud or CDN operator, not a location.

**SSL.** The certificate the domain serves on port 443 right now, even if it is expired, self-signed or issued for another name.

**Subdomains.** Certificate transparency, passive DNS, names found in earlier lookups and DNS brute-force, with wildcard filtering. Names we found in earlier lookups (more than 1.8 million hostnames so far) are checked again in each new search, so later answers don't depend on one source being up.
- The answer comes back after about 3 seconds while slower sources finish in the background; ask again for the fuller list, or send `?wait=1` to wait for them (up to about 25 seconds).
- `live` lists the names that resolve now, with IP and network. `live_count` is null until that check has run.
- A response holds up to 2,000 names, live first; `count` is always the full total. Large shared-infrastructure groups are collapsed into `pools`.
- No tool finds every subdomain: hosts that never appear in public data can't be discovered this way.

**Email security.** SPF from the domain's TXT records, DMARC from `_dmarc.{domain}`, and DKIM from 29 common selectors. `dmarc.policy` is the policy that applies: a hostname with no record of its own is covered by its registered domain (`dmarc.inherited_from`). Custom DKIM selectors (for example Amazon SES) can't be discovered this way. BIMI, MTA-STS and blocklist checks are not included.

**Caching.** Successful results are kept per section: DNS 5 minutes, WHOIS 1 hour, SSL 6 hours, subdomains 24 hours, email security 1 hour. Failed lookups are not cached.

---

## Help

Questions about keys, plans or data: support@oti-labs.com or <https://oti-labs.com/support>. Bugs and requests can also go in [Issues](https://github.com/osiris-technical-institute/domain-intelligence-api/issues), which are public, so don't post keys there.

## Terms and license

The hosted service is covered by its [terms](https://oti-labs.com/terms) (through RapidAPI: [`rapidapi/terms.md`](rapidapi/terms.md)). If we ever close the API, we'll email key holders at least 30 days before and refund unused credits bought in the 12 months before the closing date.

The code in this repository (the MCP server and the Claude plugin) is open source under the [MIT License](LICENSE).

The lookup engine was open source until December 2026. It is now developed privately and runs only as the hosted service. If you run an older copy, the hosted API has the same paths and fields: change the base address to `https://oti-labs.com` and send your key.

Copyright (c) 2026 Osiris Technical Institute.
