# OTI Labs Domain Intelligence

Look up any domain from Claude: who registered it and when (WHOIS/RDAP), its DNS records and the networks behind them, the SSL certificate it serves right now, its live subdomains with their IP addresses, and its email authentication (SPF, DKIM, DMARC). Three skills turn those lookups into finished checks.

## Skills

| Skill | Use it for |
|---|---|
| **Phishing triage** | "Is this link, sender or domain legitimate?" Checks domain age, lookalike patterns, the certificate, DNS and email authentication, then gives a verdict with the evidence. Covers "our bank details have changed" emails. |
| **Email-security audit** | Grades a domain's SPF, DKIM and DMARC setup, explains what's weak or missing, and gives the exact records to publish. |
| **Domain due diligence** | A profile of a domain before you buy it, pay or partner with the company behind it, or onboard a vendor: age, renewal risk, hosting, certificate, email setup and public subdomains. |

You don't have to call a skill by name. Ask in plain words, for example "Is paypa1-billing.com a scam?" or "Audit DMARC for example.com".

## Tools

The plugin connects Claude to one hosted MCP server, `https://oti-labs.com/mcp`. All seven tools are read-only.

| Tool | Returns |
|---|---|
| `domain_lookup` | Everything below in one call, plus whether the domain is registered |
| `whois_lookup` | Registrar, created, updated and expiry dates, nameservers, status, plus DNSSEC and the registrar's abuse contact (not in Claude's hosted connector yet) (RDAP, with port-43 WHOIS fallback). A hostname gets its registered domain's record |
| `dns_records` | A, AAAA, MX, TXT, NS, CAA and SOA records, and the network behind each address |
| `ssl_certificate` | The live certificate: issuer, validity dates, days until expiry, SANs |
| `subdomains` | Live hosts with their IPs and networks, plus names seen in certificate logs and passive DNS |
| `email_security` | SPF and DMARC records with the policy that applies (a hostname inherits its registered domain's), and DKIM keys on about 29 common selectors |
| `check_usage` | How many free lookups are left this month, or a key's balance (uses no lookup) |

## Limits and keys

No sign-up or key is needed. Without a key, Claude Code gets 1,000 lookups a month per IP address; in Claude on the web, desktop and Cowork, lookups come from a shared allowance for Claude users. For more, enter an OTI Labs key (`oti_...`) when the plugin asks for one: a free key adds 1,000 lookups a month (just an email, https://oti-labs.com/free-api-key), and prepaid credits start at $5 for 25,000 lookups, no subscription (https://oti-labs.com/domain-intelligence-api#pricing). Check a key's balance at https://oti-labs.com/my-key.

**Our own promotion in results:** without a key, each result includes a one-line note with the free lookups left this month and a link to a free OTI Labs key. When an allowance or quota runs out, the error message lists ways to get more lookups, including our paid options (prepaid credits and RapidAPI plans), with links to our pricing page. The server's instructions to Claude mention the same options. There are no ads or third-party promotions.

Have a RapidAPI key for the [Domain Intelligence API](https://rapidapi.com/osiris-technical-institute-osiris-technical-institute-default/api/domain-intelligence-api) instead? The plugin only takes OTI Labs keys. Add the MCP server yourself with your key as an `X-RapidAPI-Key` header: setup at [oti-labs.com/mcp-server](https://oti-labs.com/mcp-server).

## What the plugin sends, and where

- Each tool call sends the domain you asked about (and your OTI Labs key, if you set one) to `https://oti-labs.com/mcp`, run by OTI Labs. The key only goes to OTI Labs. Nothing runs on your computer, and the plugin has no hooks or scripts.
- To answer, the server queries public sources about that domain: RDAP and WHOIS servers, DNS servers (our own resolver asks the domain's DNS servers directly, with public resolvers as a fallback), certificate transparency logs, passive DNS services, and the domain's own web server (a TLS handshake on port 443 to read its certificate). Network names come from a public table kept on the server, so they need no outside call.
- The server never receives your conversation, files or chat history. See the [privacy policy](https://oti-labs.com/privacy) and [terms](https://oti-labs.com/terms).

## Source and support

The MCP server is open source (MIT): [github.com/osiris-technical-institute/domain-intelligence-api](https://github.com/osiris-technical-institute/domain-intelligence-api/tree/main/mcp). For help, email support@oti-labs.com or see [oti-labs.com/support](https://oti-labs.com/support); bugs can also go in [GitHub issues](https://github.com/osiris-technical-institute/domain-intelligence-api/issues). In Claude on the web, desktop or phone you can also add the server on its own, without the skills, from the [Claude directory](https://claude.ai/directory/connectors/oti-labs-domain-intelligence). Setup for other MCP clients: [oti-labs.com/mcp-server](https://oti-labs.com/mcp-server).
