# Domain Intelligence MCP server

An [MCP](https://modelcontextprotocol.io) server that gives AI agents and assistants WHOIS/RDAP, DNS, SSL, subdomain and email-security lookups for any domain.

- **Hosted endpoint:** `https://oti-labs.com/mcp` (Streamable HTTP)
- **Registry name:** `com.oti-labs/domain-intelligence`
- **No key to start:** 1,000 lookups a month per IP (per /64 for IPv6), up to 10 a minute. Hosted connectors that call from their provider's shared addresses (Claude, ChatGPT) share one pool per provider: 10,000 a month, up to 120 a minute. Keyless use on the hosted server stops at 2,000 calls a day in total and resets at 00:00 UTC.
- **After that:** add an API key ([all options](https://oti-labs.com/domain-intelligence-api#pricing)):
  - an **OTI Labs key** (`oti_...`) in the `X-OTI-Key` header: [free by email](https://oti-labs.com/free-api-key) with 1,000 lookups a month, and prepaid credits (from $5 for 25,000, no subscription) can be added to it. Each successful lookup uses a free lookup first, then a credit; results carry a `_credits` note with what's left. The same key works on the REST API.
  - a **RapidAPI key** in the `X-RapidAPI-Key` header. Calls count on your RapidAPI plan; the free plan adds another 1,000 a month.

  Either kind also works as `Authorization: Bearer <key>`, and an `oti_` key sent as `X-RapidAPI-Key` is recognised too (handy where a client only offers that field).

## Tools

| Tool | What it returns |
|---|---|
| `domain_lookup` | Everything below in one call. Big subdomain lists are trimmed (`subdomain_limit`, default 50). |
| `whois_lookup` | Registrar, created/updated/expiry dates, nameservers, status, plus DNSSEC and the registrar's abuse contact (not in Claude's hosted connector yet). RDAP first, port-43 WHOIS fallback. A hostname such as `mail.example.com` gets its registered domain's record. |
| `dns_records` | A, AAAA, MX, TXT, NS, CAA and SOA records, and the network (ASN and organisation) behind each address. |
| `ssl_certificate` | Live TLS handshake: issuer, validity dates, `days_until_expiry`, SANs, signature algorithm. |
| `subdomains` | Live hosts with IPs and networks, all names found (live first), collapsed infrastructure pools. `wait=true` waits for every source. |
| `email_security` | SPF, DMARC (with the policy that applies, including one a hostname inherits from its registered domain), and DKIM keys from ~29 common selectors. |
| `check_usage` | Lookups left and when they reset: the keyless allowance for your IP (or your app's shared pool), or the free calls and credits on your OTI Labs key. Doesn't use a lookup. |

All tools are read-only. If a domain isn't registered, every lookup tool says so: the result has `registered: false` and a `note`.

## Setup

These work without a key. To use a key, add the header shown at the end of this section.

**Claude (web, desktop and mobile)**: add it in one click from the [Claude directory](https://claude.ai/directory/connectors/oti-labs-domain-intelligence). It uses the shared pool for Claude users; to use your own key in Claude Desktop, use the `mcp-remote` setup below instead.

**Claude Code**

```bash
claude mcp add --transport http domain-intelligence https://oti-labs.com/mcp
```

**Grok Build (formerly Cursor)** (`~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project)

```json
{
  "mcpServers": {
    "domain-intelligence": {
      "url": "https://oti-labs.com/mcp"
    }
  }
}
```

**VS Code** (`~/.copilot/mcp-config.json` through MCP: Add Server > Global > Copilot Global, or `.mcp.json` at the workspace root)

```json
{
  "mcpServers": {
    "domain-intelligence": {
      "type": "http",
      "url": "https://oti-labs.com/mcp",
      "tools": ["*"]
    }
  }
}
```

**Devin Desktop (formerly Windsurf)** (`~/.config/devin/mcp_config.json`, `%APPDATA%\devin\mcp_config.json` on Windows, or `.devin/mcp_config.json` in a project)

```json
{
  "mcpServers": {
    "domain-intelligence": {
      "url": "https://oti-labs.com/mcp",
      "transport": "http"
    }
  }
}
```

**Claude Desktop and other stdio-only clients**, through [`mcp-remote`](https://www.npmjs.com/package/mcp-remote):

```json
{
  "mcpServers": {
    "domain-intelligence": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://oti-labs.com/mcp"]
    }
  }
}
```

**Adding a key.** Claude Code: append `--header "X-OTI-Key: YOUR_KEY"`. Grok Build, VS Code and Devin Desktop: add `"headers": { "X-OTI-Key": "YOUR_KEY" }` next to the URL. `mcp-remote`: add `"--header", "X-OTI-Key:YOUR_KEY"` to `args`. For a RapidAPI key, use `X-RapidAPI-Key` as the header name instead.

## Example prompts

- "How old is example.com and who is the registrar?"
- "Is this domain suspicious? Check its age, SSL issuer and SPF/DMARC."
- "List the live subdomains of example.com with their IPs."
- "Who hosts the addresses behind mail.example.com, and is it covered by DMARC?"
- "When do the SSL certificates for these 10 domains expire?"

## Self-hosting

The server is one file. RapidAPI keys go through RapidAPI. OTI Labs keys (`oti_...`) go to `DI_INTERNAL_BASE`, which checks the key and its credits. Keyless calls go to `DI_INTERNAL_BASE` with `RAPIDAPI_PROXY_SECRET` and are counted in Redis (`REDIS_URL`):

```bash
pip install -r requirements.txt
uvicorn server:app --host 127.0.0.1 --port 8002
```

To send keyed calls to your own copy of the API instead of RapidAPI, set `DI_API_BASE` (and `DI_PROXY_SECRET` if your API checks one).

Keyless limits can be changed with `MCP_KEYLESS_MONTHLY`, `MCP_KEYLESS_PER_MINUTE`, `MCP_PROVIDER_MONTHLY`, `MCP_PROVIDER_PER_MINUTE` and `MCP_KEYLESS_DAILY_CEILING`. ChatGPT's connector addresses come from `chatgpt-connectors.json`, which `refresh_openai_ranges.py` downloads from OpenAI; run it once a day from cron. Without that file, ChatGPT calls are counted per IP. Claude's outbound range is built in.
