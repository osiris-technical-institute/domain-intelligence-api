"""Subdomain discovery: passive DNS plus our own DNS work, with a live/historical split.

Pipeline version 2 (2026-12). Sources queried concurrently for a fast first response:
  1. thc        - ip.thc.org passive-DNS/CT/reverse-DNS dataset, paged JSON API (~0.4 s a
                  page). Names land page by page, so the fast snapshot carries the first pages;
                  deep paging for very large domains continues in the background and stops
                  early when THC's per-IP allowance runs low (x-ratelimit-remaining), so other
                  lookups keep theirs.
  2. rapiddns   - passive DNS (HTML table). Crawlers' requests are spaced server-wide, and a
                  429 is retried once after a pause.
  3. history    - names this server discovered for the domain before (SQLite), re-checked on
                  every lookup. Only names from the enabled sources are stored.
  4. dns-brute  - base + learned wordlist; skipped on wildcard zones.

Then, in the background (inline for the monitoring cron), on the merged set:
  - liveness: resolve the names now, most likely first; timeouts are retried once (public
    resolvers throttle bursts; a timeout is not an answer, an NXDOMAIN is); strict wildcard
    filtering (several random probes per zone, CNAME target and address sets);
  - tls-certs: names from the TLS certificates of live hosts (subjectAltName);
  - permutations: words under discovered sub-zones and variants of live names, each
    checked against its zone's wildcard.

Optional sources, OFF unless named in SUBDOMAINS_EXTRA_SOURCES (comma list), for self-hosters
whose use fits each source's terms: crt.sh (Sectigo: personal, non-commercial use),
certspotter (unauthenticated use is personal/evaluation; CERTSPOTTER_API_KEY uses an account
and also turns it on), hackertarget, virustotal (needs VT_API_KEY; the public API is
non-commercial), subfinder (needs the binary), otx (needs OTX_API_KEY).

Resolvers: SUBDOMAINS_RESOLVERS (comma list, default 8 public anycast resolvers) and
SUBDOMAINS_RESOLVER_PORT, e.g. a local recursive resolver on 127.0.0.1. A configured resolver
is probed at most once a minute; if it fails the probe, or most answers in a live check time
out, the public pool is used for 5 minutes (so a stopped resolver can't mark every host down).

Response shape (unchanged from version 1):
  count, live_count, returned, subdomains, live, pools, sources_used, warnings
"""
import asyncio
import contextvars
import itertools
import logging
import os
import re
import secrets
import sqlite3
import ssl
import time
import weakref
from typing import Optional

import httpx

log = logging.getLogger("domain-intel.subdomains")

# Who started the lookup, set per request by the API middleware (set_caller): "api" (keys, MCP),
# "human" (a browser), "bot" (crawlers and scripts on public pages), or "internal" (no request:
# the daily monitor, MSP jobs, self-hosted copies without the middleware).
_CALLER = contextvars.ContextVar("subdomains_caller", default="internal")
_CALLERS = ("api", "human", "bot", "internal")


def set_caller(kind: str) -> None:
    _CALLER.set(kind if kind in _CALLERS else "internal")

# Bumped when discovery changes enough that a day-to-day diff would mislead: the daily
# monitor re-baselines subdomains once (no alerts) when this differs from the snapshot's.
PIPELINE_VERSION = 2

# Per-source timeouts: short connect (fail fast on unreachable hosts), patient read.
CONNECT_TIMEOUT = 2.5


def _timeout(read: float) -> httpx.Timeout:
    return httpx.Timeout(read, connect=CONNECT_TIMEOUT, write=read, pool=read)


THC_TIMEOUT          = _timeout(8.0)
# RapidDNS takes over 7 s to start answering on some large domains (12.6 s on one measured
# 2026-12-12), so with today's 7 s it never answered for them, on any try. It runs in the background
# (the first answer doesn't wait past the 3 s deadline), so a longer wait costs nothing up front.
RAPIDDNS_TIMEOUT     = _timeout(float(os.environ.get("SUBDOMAINS_RAPIDDNS_READ_TIMEOUT", "20")))
CRT_TIMEOUT          = _timeout(9.0)
CERTSPOTTER_TIMEOUT  = _timeout(6.0)
HACKERTARGET_TIMEOUT = _timeout(4.0)
OTX_TIMEOUT          = _timeout(2.5)
VT_TIMEOUT           = _timeout(6.0)

THC_URL       = "https://ip.thc.org/api/v1/lookup/subdomains"
THC_PAGE_SIZE = 100                                                        # API maximum per page
# THC lists names alphabetically, so a page cap cuts off the end of the alphabet on huge domains:
# lookups for API callers, people and the monitor page deep (in the background), pausing for THC's
# refill (about 1 request every 2 s) whenever the allowance drops below the reserve. THC's refill
# allows about 43,000 pages a day for the whole server.
THC_MAX_PAGES     = int(os.environ.get("SUBDOMAINS_THC_MAX_PAGES", "500"))     # up to 50,000 names
THC_RESERVE       = int(os.environ.get("SUBDOMAINS_THC_RESERVE", "40"))
THC_DEEP_WAIT     = float(os.environ.get("SUBDOMAINS_THC_DEEP_WAIT", "1200"))  # time budget of one deep pager (500 pages alone take about 11 min)
THC_REFILL_PER_S  = 0.5
# Lookups started by bots (uncached report pages for crawlers): same fast answer, but their deep
# paging only uses spare allowance: it pauses whenever the allowance is below a higher reserve, so
# the reserve stays free for API callers and people. Bots still finish the list, more slowly,
# because their result is cached for 24 h and shown to the people who open that report later.
THC_RESERVE_BOT   = int(os.environ.get("SUBDOMAINS_THC_RESERVE_BOT", "150"))
THC_DEEP_WAIT_BOT = float(os.environ.get("SUBDOMAINS_THC_DEEP_WAIT_BOT", "1800"))
# Domains with wildcard DNS: on some, passive DNS is nearly all junk (anything anyone typed
# resolves; measured: 337 pages, 0 real hosts), on others it holds many real hosts (a multi-tenant
# service: 838 real live hosts beyond page 20). So they are never cut short, but past this many
# pages (once the brute-force probe has seen the wildcard) they page only above a higher reserve,
# so a huge junk list can't hold THC's allowance at the reserve for everyone else. That reserve
# sits between the API reserve and the bot reserve (default: halfway), so an API caller's or a
# person's wildcard domain still pages ahead of bots. Bots keep their own reserve on any domain.
THC_WILDCARD_PAGES = int(os.environ.get("SUBDOMAINS_THC_WILDCARD_PAGES", "20"))
THC_RESERVE_WILDCARD = int(os.environ.get("SUBDOMAINS_THC_RESERVE_WILDCARD", str((THC_RESERVE + THC_RESERVE_BOT) // 2)))
BOT_BACKGROUND_CONCURRENCY = int(os.environ.get("SUBDOMAINS_BOT_CONCURRENCY", "2"))   # per worker
# Interim live split. Version 1 stopped THC at 50 pages, so a large domain had its live/historical
# split within about 15 to 60 s; here THC pages to the end (up to 20 minutes on the largest
# domains), and the split would only come with the full result. So when the background pass is
# still waiting for a source INTERIM_AFTER s after the lookup started, or THC has paged
# INTERIM_THC_PAGES pages and goes on, the live check (wildcard filter included) runs once on the
# names known so far, and that tiered result is cached still marked enriching (the source still
# running shows as "enriching"); the full result replaces it as before, and an interim result
# never replaces a full one (checked in Redis, so across workers too). The interim check is
# background work (DNS share) and holds a bot's background turn. Skipped when every source
# finishes first; cancelled when they finish during it. INTERIM_AFTER=0 turns it off.
INTERIM_AFTER     = float(os.environ.get("SUBDOMAINS_INTERIM_AFTER", "40"))
INTERIM_THC_PAGES = int(os.environ.get("SUBDOMAINS_INTERIM_THC_PAGES", "50"))
# Requests to the shared sources (THC, RapidDNS): when many lookups start at the same moment on a
# busy worker, TLS handshakes time out (measured: 60 lookups at once, 23 THC connections timed
# out, RapidDNS failed for 3 API lookups). Connection failures are retried twice, and bots take
# turns (this many requests at a time per worker) so a crawler burst can't crowd out API callers
# and people.
FETCH_RETRIES = 2
# THC sometimes answers 5xx ("503 Service Temporarily Unavailable", seen when several pagers resumed
# at the same moment after waiting for the refill). Those are retried after a few seconds, up to
# this many times in a row, instead of ending the paging.
THC_5XX_RETRIES = 3
BOT_FETCH_CONCURRENCY = int(os.environ.get("SUBDOMAINS_BOT_FETCH_CONCURRENCY", "4"))   # per worker
# RapidDNS has no published limit but answers 429 to bursts: 20 API lookups with 40 crawler report
# pages started at the same moment got 3 of the API lookups rate-limited. Crawlers' requests are
# therefore spaced server-wide (one every RAPIDDNS_BOT_SPACING s, through Redis); API callers,
# people and the monitor go at once and move the crawlers' next slot back. A crawler that would
# wait longer than RAPIDDNS_BOT_MAX_WAIT skips RapidDNS for that lookup. A 429 is retried once
# after a pause (RapidDNS shows as enriching meanwhile) and keeps crawlers off for 30 s. Everyone
# but crawlers then gets one more try, RAPIDDNS_LATE_PAUSE plus up to 45 s after the second (0 turns
# it off): 50 API lookups started within 22 s had RapidDNS answer about the first 33 requests and
# then refuse everything, retries 20 to 30 s later included, for at least 35 s.
RAPIDDNS_BOT_SPACING  = float(os.environ.get("SUBDOMAINS_RAPIDDNS_BOT_SPACING", "2.0"))
RAPIDDNS_BOT_MAX_WAIT = float(os.environ.get("SUBDOMAINS_RAPIDDNS_BOT_MAX_WAIT", "600"))
RAPIDDNS_429_RETRIES  = int(os.environ.get("SUBDOMAINS_RAPIDDNS_429_RETRIES", "1"))
RAPIDDNS_RETRY_PAUSE  = float(os.environ.get("SUBDOMAINS_RAPIDDNS_RETRY_PAUSE", "20"))
RAPIDDNS_LATE_PAUSE   = float(os.environ.get("SUBDOMAINS_RAPIDDNS_LATE_PAUSE", "75"))
RAPIDDNS_BOT_BACKOFF  = 30.0
RAPIDDNS_SHARED_KEY   = os.environ.get("SUBDOMAINS_RAPIDDNS_SHARED_KEY", "di:rapiddns:botnext").strip()
CERTSPOTTER_HOURLY = int(os.environ.get("CERTSPOTTER_HOURLY", "10"))   # free account: 10 queries an hour
# The live check covers up to LIVENESS_BUDGET names on the public resolvers (as today: more would
# trip their limits) and up to LIVENESS_BUDGET_LOCAL on a configured local resolver. Measured on a
# very large test 2 domain (11,692 names, local resolver): the first 5,000 gave 4,141 live hosts in
# 6 s, every name 6,709 in 11 s. An earlier rule checked names THC had seen in the last 400 days
# first; on that domain 4,375 of the live hosts were names THC last saw longer ago, and that order
# found 2,207 live in its first 5,000, so it was dropped.
LIVENESS_BUDGET_LOCAL = int(os.environ.get("SUBDOMAINS_LIVENESS_BUDGET_LOCAL", "30000"))

SUBFINDER_BIN       = os.environ.get("SUBFINDER_BIN", "/usr/local/bin/subfinder")
SUBFINDER_MAXTIME   = os.environ.get("SUBFINDER_MAXTIME", "1")
SUBFINDER_SRC_TO    = os.environ.get("SUBFINDER_SRC_TIMEOUT", "15")
SUBFINDER_HARD_KILL = 90
SUBFINDER_PARSE_CAP = 20000

DNS_BRUTE_TIMEOUT     = 1.0    # per name; NXDOMAIN comes back fast
DNS_BRUTE_CONCURRENCY = 100
BRUTE_FLOOR_GRACE     = 2.5    # extra time for the brute force to make the fast snapshot

SOFT_DEADLINE = 3.0            # fast mode returns after this; the rest finishes in the background
WAIT_DEADLINE = float(os.environ.get("SUBDOMAINS_WAIT_DEADLINE", "20.0"))
WAIT_CAP      = float(os.environ.get("SUBDOMAINS_WAIT_CAP", "22.0"))      # under the API's 25 s hard timeout

LOW_COVERAGE_THRESHOLD = 20    # warnings only below this many names

# Liveness
LIVENESS_BUDGET            = int(os.environ.get("SUBDOMAINS_LIVENESS_BUDGET", "5000"))
LIVENESS_CONCURRENCY       = int(os.environ.get("SUBDOMAINS_LIVENESS_CONCURRENCY", "100"))
LIVENESS_TIMEOUT           = float(os.environ.get("SUBDOMAINS_LIVENESS_TIMEOUT", "2.0"))
LIVENESS_RETRY_TIMEOUT     = 3.5
LIVENESS_RETRY_CAP         = 2000
LIVENESS_RETRY_CONCURRENCY = 30
WILDCARD_PROBES            = 4
WILDCARD_POOL_PROBES       = 40     # more probes when a zone's catch-all rotates (pool or several CNAME targets)
SECOND_LOOK_CAP            = 1000   # names asked again per lookup (_settle)
SECOND_LOOK_GROUP          = 20     # groups this large (same CNAME target or /16) are sampled first
SECOND_LOOK_SAMPLE         = 5
SECOND_LOOK_CONCURRENCY    = 30     # names asked at once (3 queries each, one per resolver)
WILDCARD_RECHECK_MIN       = 5      # a sub-zone with this many answers is probed again if it read as "no wildcard"
# One address from each of the first 3 operators with a public address that answers.
SECOND_LOOK_OPERATORS      = (("1.1.1.1", "1.0.0.1"), ("8.8.8.8", "8.8.4.4"), ("9.9.9.9", "149.112.112.112"),
                              ("208.67.222.222", "208.67.220.220"))
WILDCARD_ZONE_CAP          = 200
LIVE_CAP                   = int(os.environ.get("SUBDOMAINS_LIVE_CAP", "2000"))
POOL_MIN  = 40
POOL_KEEP = 3

# Background enrichment (TLS certificate names, sub-zone words, permutations)
EXPAND_ON          = os.environ.get("SUBDOMAINS_EXPAND", "1") != "0"
TLS_HOSTS          = 40
TLS_TIMEOUT        = 5.0
TLS_CONCURRENCY    = 10
EXPAND_CAP         = 3000
EXPAND_CONCURRENCY = 100

# Every DNS query holds a socket until it is answered or times out, and a worker may have only
# 1,024 files open (systemd's default soft limit). Ten lookups at once, each with its own
# 100-wide brute force, liveness pass and permutations, ran past it ("Too many open files":
# THC, history and new connections failed). One cap per worker bounds every query; background
# passes (liveness, enrichment, the monitor) may use only part of it, so first answers always
# have room.
DNS_MAX_INFLIGHT   = int(os.environ.get("SUBDOMAINS_DNS_MAX_INFLIGHT", "400"))
DNS_MAX_BACKGROUND = int(os.environ.get("SUBDOMAINS_DNS_MAX_BACKGROUND", "200"))

_PUBLIC_RESOLVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
                     "208.67.222.222", "208.67.220.220"]
_RESOLVERS = [s.strip() for s in os.environ.get("SUBDOMAINS_RESOLVERS", "").split(",") if s.strip()]     or list(_PUBLIC_RESOLVERS)
_RESOLVER_PORT = int(os.environ.get("SUBDOMAINS_RESOLVER_PORT", "53"))
# A configured resolver (e.g. a local unbound) falls back to the public pool when it fails.
_CUSTOM_RESOLVERS = _RESOLVERS != _PUBLIC_RESOLVERS or _RESOLVER_PORT != 53
RESOLVER_RECHECK = 60      # probe a configured resolver at most once a minute
RESOLVER_BACKOFF = 300     # after a failure, use the public pool for 5 minutes
_POOL = {"bad_until": 0.0, "checked": 0.0}
# Public addresses that stop answering this server leave the pool (measured 2026-12-11: 9.9.9.9
# and 9.9.9.10 dropped all DNS from the server, UDP and TCP, while 149.112.112.112 answered; with
# a query's lifetime equal to its timeout, every query sent there timed out).
PUBLIC_RECHECK = 300       # probe each public address at most every 5 minutes (in the background)
PUBLIC_MIN_OK  = 4         # fewer answering = trouble on our side: keep the full list
# Quad9 answered this server for minutes at a time and then dropped every query again (2026-12-11/12),
# so one passing probe isn't enough: an address that misses a probe stays out for PUBLIC_BAD_HOLD s
# and comes back once it has answered every probe since (at least PUBLIC_GOOD_PROBES of them).
PUBLIC_BAD_HOLD    = 1800
PUBLIC_GOOD_PROBES = 2
_PUB = {"ok": list(_PUBLIC_RESOLVERS), "checked": 0.0, "task": None, "bad_until": {}, "streak": {}}

# History of discovered names (durable SQLite, not Redis, which evicts)
_SERVICE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HISTORY_DB = os.environ.get("SUBDOMAINS_HISTORY_DB", os.path.join(_SERVICE_ROOT, "data", "subdomain_history.db"))
if HISTORY_DB.strip().lower() in ("", "0", "off", "none"):
    HISTORY_DB = ""
HISTORY_MAX_AGE_DAYS = 365
HISTORY_PER_DOMAIN   = 20000

EXTRA_SOURCES   = {s.strip().lower() for s in os.environ.get("SUBDOMAINS_EXTRA_SOURCES", "").split(",") if s.strip()}
OTX_KEY         = os.environ.get("OTX_API_KEY", "").strip()
VT_KEY          = os.environ.get("VT_API_KEY", "").strip()
CERTSPOTTER_KEY = os.environ.get("CERTSPOTTER_API_KEY", "").strip()

# Sources that are our own work (they always answer); the rest are passive sources.
_LOCAL_SOURCES = {"dns-brute", "history", "tls-certs", "permutations"}

# ~500 curated common subdomains — covers the patterns most real infra uses.
# Order roughly by frequency: web/mail first, then admin/api/dev tooling,
# then provider/cloud-specific, then long-tail. Bruteforce stops at NXDOMAIN
# so unused entries cost ~one async timeout each, capped by concurrency.
_BRUTE_WORDLIST = [
    # Core web
    "www", "www2", "www3", "web", "web1", "web2", "m", "mobile", "app", "apps",
    "static", "assets", "cdn", "cdn1", "cdn2", "media", "img", "images", "files",
    "downloads", "download", "dl", "uploads", "upload", "video", "videos", "stream",
    # Mail / messaging
    "mail", "mail2", "smtp", "smtp1", "smtp2", "pop", "pop3", "imap", "imap2",
    "webmail", "email", "exchange", "owa", "mx", "mx1", "mx2", "mx3", "relay",
    "autodiscover", "autoconfig", "mta", "mta1", "mta2", "outbound", "inbound",
    "spam", "antispam", "newsletter", "marketing", "campaign", "campaigns",
    # DNS / infrastructure
    "ns", "ns1", "ns2", "ns3", "ns4", "ns5", "dns", "dns1", "dns2", "dns3",
    "resolver", "nameserver", "whois", "rdap",
    # Admin / management
    "admin", "administrator", "adm", "manage", "manager", "console", "control",
    "panel", "cp", "cpanel", "whm", "plesk", "directadmin", "webadmin", "siteadmin",
    "dashboard", "control-panel", "controlpanel", "backend", "backoffice", "intranet",
    # API / dev
    "api", "api1", "api2", "api3", "apiv1", "apiv2", "api-v1", "api-v2",
    "rest", "graphql", "gql", "ws", "wss", "websocket", "rpc", "grpc",
    "developer", "developers", "dev", "dev1", "dev2", "developer-api", "api-dev",
    "sandbox", "sandbox1", "playground", "demo", "demo1", "demo2", "trial",
    "test", "test1", "test2", "test3", "testing", "qa", "uat", "staging",
    "stage", "stg", "preprod", "pre-prod", "preview", "beta", "alpha", "experimental",
    # Auth / identity
    "auth", "oauth", "sso", "login", "logout", "signin", "signout", "signup",
    "register", "account", "accounts", "id", "identity", "idp", "saml", "openid",
    "passport", "credentials", "verify", "verification", "2fa", "mfa", "otp",
    # User / profile
    "user", "users", "profile", "profiles", "my", "me", "home", "settings",
    "preferences", "notifications", "messages", "inbox",
    # Commerce / billing
    "shop", "store", "buy", "checkout", "cart", "order", "orders", "pay",
    "payment", "payments", "billing", "invoice", "invoices", "subscriptions",
    "subscribe", "pricing", "plans", "upgrade", "wallet", "balance",
    # Support / help
    "support", "help", "helpdesk", "service", "services", "contact", "feedback",
    "docs", "doc", "documentation", "wiki", "knowledgebase", "kb", "faq",
    "tickets", "ticket", "status", "statuspage", "uptime", "health",
    # Content / pages
    "blog", "blogs", "news", "press", "media", "events", "community", "forum",
    "forums", "board", "discussion", "discussions", "answers", "questions",
    "search", "find", "directory", "listing", "listings", "explore", "discover",
    # File / data
    "data", "stats", "statistics", "analytics", "metrics", "reports", "report",
    "logs", "log", "monitor", "monitoring", "graph", "graphs", "chart", "charts",
    "ftp", "sftp", "ftps", "tftp", "rsync", "nfs", "smb", "samba",
    "git", "gitlab", "gitea", "gogs", "svn", "cvs", "hg", "bzr",
    "repo", "repos", "registry", "docker-registry", "container-registry",
    "artifacts", "artifact", "nexus", "jfrog", "harbor", "quay",
    # CI/CD
    "ci", "cicd", "build", "builds", "jenkins", "drone", "concourse", "travis",
    "circle", "circleci", "actions", "pipeline", "pipelines", "deploy", "deployment",
    "release", "releases", "publish",
    # Monitoring / observability
    "grafana", "prometheus", "alert", "alerts", "alertmanager", "kibana", "elastic",
    "elasticsearch", "logstash", "splunk", "datadog", "newrelic", "sentry",
    "rollbar", "bugsnag", "honeybadger", "pagerduty", "statuspage",
    # Database
    "db", "db1", "db2", "database", "databases", "mysql", "postgres", "postgresql",
    "mongo", "mongodb", "redis", "memcached", "cassandra", "couchdb", "elastic",
    "rds", "warehouse", "datalake", "datawarehouse", "olap", "oltp",
    # Cloud / infra
    "aws", "azure", "gcp", "cloud", "k8s", "kubernetes", "kube", "helm",
    "rancher", "openshift", "eks", "gke", "aks", "ecs", "fargate",
    "vm", "vm1", "vm2", "node", "node1", "node2", "node3", "host", "host1",
    "server", "server1", "server2", "srv", "srv1", "srv2",
    "lb", "loadbalancer", "load-balancer", "haproxy", "nginx", "traefik", "envoy",
    "proxy", "reverse-proxy", "fwd", "forward", "gateway", "gw", "edge",
    "router", "switch", "firewall", "vpn", "openvpn", "wireguard", "ipsec",
    "vpn1", "vpn2", "remote", "rdp", "ssh", "ssh1", "ssh2", "bastion", "jump",
    "jumpbox", "jumphost", "tunnel", "ngrok",
    # Geographic / regional
    "us", "us-east", "us-west", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu", "eu-west", "eu-west-1", "eu-central", "eu-central-1", "eu-north",
    "ap", "ap-south", "ap-southeast", "ap-northeast", "asia", "asia-pacific",
    "uk", "us-prod", "uk-prod", "eu-prod", "americas", "emea", "apac",
    "east", "west", "north", "south", "central", "global",
    # Environment
    "prod", "production", "live", "main", "master",
    "internal", "intranet", "private", "secure", "vault", "secret", "secrets",
    "corp", "corporate", "office", "hq", "headquarters", "lan", "wan",
    # CMS / web stacks
    "wp", "wordpress", "drupal", "joomla", "ghost", "magento", "shopify",
    "blog", "cms", "site", "sites", "publish", "publisher", "editor",
    # Specific common services
    "jira", "confluence", "bitbucket", "trello", "asana", "monday", "linear",
    "slack", "teams", "discord", "zoom", "meet", "calendar", "schedule",
    "hubspot", "salesforce", "sf", "marketo", "intercom", "drift", "zendesk",
    "freshdesk", "helpscout", "kayako", "olark", "tawk", "crisp",
    "okta", "auth0", "onelogin", "duo", "lastpass", "1password", "bitwarden",
    "looker", "tableau", "powerbi", "metabase", "redash", "superset", "mode",
    "segment", "amplitude", "mixpanel", "heap", "fullstory", "logrocket",
    "stripe", "paypal", "square", "braintree", "razorpay", "paddle", "chargebee",
    "twilio", "sendgrid", "mailgun", "mandrill", "postmark", "ses", "mailchimp",
    "klaviyo", "convertkit", "activecampaign", "drip", "constant-contact",
    # SaaS subdomain patterns (tenant-style won't match but flagship subs will)
    "secure", "secure1", "secure2", "ssl", "tls", "encrypted", "private",
    "client", "clients", "partner", "partners", "vendor", "vendors", "supplier",
    "enterprise", "business", "team", "teams", "workspace", "workspaces",
    "tenant", "tenants", "org", "orgs", "organization", "organizations",
    "company", "companies", "site", "sites", "portal", "portals",
    # Static / asset CDN patterns
    "s1", "s2", "s3", "s4", "s5", "static1", "static2", "static3",
    "i1", "i2", "i3", "img1", "img2", "img3", "image1", "image2",
    "a1", "a2", "a3", "asset1", "asset2", "asset3", "assets1", "assets2",
    "media1", "media2", "video1", "video2", "stream1", "stream2",
    "fonts", "font", "css", "js", "javascript", "scripts", "lib", "libs", "vendor",
    # Misc / legacy
    "old", "new", "legacy", "deprecated", "v1", "v2", "v3", "v4", "v5",
    "alpha", "beta", "gamma", "rc", "rc1", "rc2", "snapshot", "nightly",
    "tmp", "temp", "temporary", "draft", "drafts", "wip", "todo",
    "backup", "backups", "bak", "archive", "archives", "history",
    "internal-tools", "tools", "tooling", "utility", "utilities", "util", "utils",
    "labs", "lab", "research", "rnd", "r-and-d", "innovation",
    "go", "redirect", "redir", "link", "links", "short", "shortlink",
    # Education / community
    "learn", "learning", "education", "edu", "school", "academy", "training",
    "courses", "course", "tutorial", "tutorials", "lessons", "guide", "guides",
    # Other commonly-found
    "www-staging", "www-dev", "www-test", "www-uat", "www-qa",
    "auth-dev", "auth-staging", "auth-prod",
    "api-dev", "api-staging", "api-prod", "api-internal", "api-public",
    "internal-api", "private-api", "public-api",
    "app-dev", "app-staging", "app-prod",
    "static-cdn", "static-assets", "static-files",
    # Cloud-native / modern infra (added 2026-05-31)
    "argo", "argocd", "flux", "istio", "consul", "nomad", "vault-prod",
    "terraform", "atlantis", "spinnaker", "tekton", "keycloak", "authentik",
    "minio", "ceph", "longhorn", "rook", "velero", "thanos", "loki", "tempo",
    "victoriametrics", "cortex", "mimir", "opentelemetry", "otel", "jaeger", "zipkin",
    "vector", "fluentd", "fluentbit", "telegraf", "influx", "influxdb", "timescale",
    "clickhouse", "trino", "presto", "spark", "flink", "airflow", "dagster", "prefect",
    "dbt", "kafka", "pulsar", "rabbitmq", "nats", "temporal", "celery",
    "feature", "features", "flags", "flagsmith", "unleash", "launchdarkly",
    "webhook", "webhooks", "callback", "callbacks", "events", "eventbus", "queue",
    "cdn-edge", "edge1", "edge2", "origin", "origin1", "origin2", "ingress", "egress",
    # AI / ML era (added 2026-05-31)
    "ml", "ai", "mlflow", "kubeflow", "triton", "inference", "models", "model",
    "embeddings", "vector-db", "rag", "llm", "gpu", "notebook", "notebooks", "jupyter",
]

# Learned wordlist: labels that occur under 3+ registered domains in passive-DNS data from
# THC (allowed source), most common first. Built by make_wordlist.py; evaluation domains excluded.
_LEARNED_WORDS = """
www api blog admin dev app staging docs community test a academy accounts assets
autodiscover cdn email account edge mcp auth beta blogs brand connect demo developer events
link ns status about access billing careers developers dl go ai akamai-test api2 artifacts c
code content cs data de headers images live mail ns1 ssh static support a1 acapi akamai
akamai-test-origin analytics antivirus apps az blogg br business chat ci click cloud cms
compliance cp cpanel ct ctf dashboard fed fr ftp get hooks info labs links m ns2 preview r2
sandbox track video vpn webhooks ws ab acme action adfs agents ajax alpha amp ap api-dev
api-test apollo ask assurance attend au autoconfig b back basic bbs bde be bounce bt bugs
build builder ca cache-test cat ccf-users cim-api cim-api-qa cim-dev cl cloudmail cmp cn
cname colo company compass connecthub create da daip dapi debug demo2 design desktop dev-api
dev2 devtools dict dns dochub-lab engage enterprise es eu feedback fl2 foobar forms forum fw
gerrit gov guardian gw help hostmaster httpbin i icons infra insight insights internal
investors ip ipfs jam jump learn login marketing mta-sts mx my n8n network newsletter ns3
ogimg operator pages pal partners past podcasts registry releases rt search secure source
spec sso start stg store stream try users voting webmail wiki
""".split()

# Base list first, then learned words not already in it.
_WORDS = list(dict.fromkeys(_BRUTE_WORDLIST + _LEARNED_WORDS))
# Words tried under discovered sub-zones (e.g. x.corp.example.com): the most common ones.
_SUBZONE_WORDS = list(dict.fromkeys((_LEARNED_WORDS or _BRUTE_WORDLIST)[:150]))
_ENV_WORDS = ["dev", "staging", "stg", "test", "qa", "uat", "prod", "int", "internal",
              "beta", "demo", "sandbox", "preview", "new", "old", "v2"]


# A syntactically valid hostname: dot-separated labels of [a-z0-9-], no leading or
# trailing hyphen per label. Drops passive-DNS junk — underscore service records
# (_dmarc.*, *._domainkey.*), poisoned/garbage entries — that aren't real web hosts.
_VALID_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
# Labels that mark email-authentication DNS records (not web hosts).
_EMAIL_AUTH_LABELS = {"dkim", "domainkey", "dmarc"}


def _add(out: set, candidate: str, domain: str) -> None:
    """Validate and add a candidate hostname to the result set."""
    if not candidate:
        return
    n = candidate.strip().lower().rstrip(".")
    if not n or n.startswith("*"):
        return
    if n != domain and not n.endswith("." + domain):
        return
    if not _VALID_HOST_RE.match(n):
        return
    # Drop email-authentication DNS records (DKIM/DMARC key hosts) — not web hosts;
    # the dedicated email-security endpoint surfaces those instead.
    if _EMAIL_AUTH_LABELS.intersection(n.split(".")):
        return
    out.add(n)


# THC's allowance as last seen (every response carries x-ratelimit-remaining), so lookups running
# side by side see each other's use instead of all paging past the reserve. The estimate is shared
# by every process on the server (the API's workers, the monitor, MSP reports) through one Redis
# hash: each THC response writes it, and each page claims a token from it in one atomic step, so a
# bot lookup in one worker can't page on a stale view while a customer's lookup in the other worker
# holds the allowance at the reserve. Without Redis each process keeps its own estimate.
THC_SHARED_KEY = os.environ.get("SUBDOMAINS_THC_SHARED_KEY", "di:thc:allowance").strip()
_THC_SEEN = {"rem": None, "t": 0.0}
_THC_SHARED = {"off_until": 0.0, "slow_since": 0.0}
# A Redis answer slower than SHARED_TIMEOUT (a worker busy at the start of a crawler burst) makes only
# that call use the process's own copy; Redis is left alone for a minute only after other errors, or
# when answers stay slow for SHARED_SLOW_FOR seconds with none in time. Waiting for one of the
# client's 4 connections counts as slow too: in a crawler burst one worker's calls queue for them
# (the pool used to give up after 1 s with "No connection available", which turned sharing off in
# both workers and let THC fall to 74 with the test reserve at 150).
SHARED_TIMEOUT = 2.0
SHARED_SLOW_FOR = 10.0


def _slow_error(exc: Exception) -> bool:
    """A slow answer rather than a broken Redis: the call's time limit, the client's read timeout,
    or no free connection in the client's pool in time."""
    return (isinstance(exc, asyncio.TimeoutError) or type(exc).__name__ == "TimeoutError"
            or "No connection available" in str(exc))


def _shared_failed(state: dict, exc: Exception, what: str) -> None:
    now = time.monotonic()
    if _slow_error(exc):
        if not state["slow_since"]:
            state["slow_since"] = now
            log.info("subdomain_%s_shared_slow", what)
            return
        if now - state["slow_since"] < SHARED_SLOW_FOR:
            return
    state["off_until"] = now + 60
    state["slow_since"] = 0.0
    log.warning("subdomain_%s_shared_off error=%s", what, type(exc).__name__)
_clock = time.monotonic          # replaced in tests
_wall = time.time                # shared estimate's clock (same for every process); replaced in tests

# KEYS[1] = hash {rem, t}; ARGV = now, refill per second, reserve. Returns "none" (nothing seen
# yet), "low:<estimate>" (below the reserve, nothing claimed) or "ok:<estimate>" (one token claimed).
_THC_CLAIM_LUA = """
local rem = tonumber(redis.call('HGET', KEYS[1], 'rem'))
local t = tonumber(redis.call('HGET', KEYS[1], 't'))
if not rem or not t then return 'none' end
local now = tonumber(ARGV[1])
if now < t then t = now end
local est = rem + tonumber(ARGV[2]) * (now - t)
if est > 250 then est = 250 end
if est < tonumber(ARGV[3]) then return 'low:' .. tostring(est) end
redis.call('HSET', KEYS[1], 'rem', tostring(est - 1), 't', ARGV[1])
redis.call('EXPIRE', KEYS[1], 3600)
return 'ok:' .. tostring(est)
"""
_THC_NOTE_LUA = """
redis.call('HSET', KEYS[1], 'rem', ARGV[1], 't', ARGV[2])
redis.call('EXPIRE', KEYS[1], 3600)
return 1
"""


def _thc_estimate():
    if _THC_SEEN["rem"] is None:
        return None
    return min(250.0, _THC_SEEN["rem"] + THC_REFILL_PER_S * (_clock() - _THC_SEEN["t"]))


_THC_REDIS = weakref.WeakKeyDictionary()          # event loop -> Redis client


def _thc_redis():
    """A small Redis client of its own per event loop: at most 4 connections per process, so the
    shared estimate never adds more than 4 open files to a worker (the app's cache pool has no cap).
    Waits for a free connection and socket reads are limited a little above SHARED_TIMEOUT, so the
    call's own time limit decides and a wait counts as slow (_slow_error)."""
    loop = asyncio.get_running_loop()
    c = _THC_REDIS.get(loop)
    if c is None:
        import redis.asyncio as aioredis
        pool = aioredis.BlockingConnectionPool.from_url(
            os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"), max_connections=4,
            timeout=SHARED_TIMEOUT + 0.5, socket_timeout=SHARED_TIMEOUT + 0.5,
            socket_connect_timeout=SHARED_TIMEOUT + 0.5, decode_responses=True)
        c = _THC_REDIS[loop] = aioredis.Redis(connection_pool=pool)
    return c


async def _thc_shared(script: str, *args):
    """Run one of the scripts above on the shared hash. None when Redis isn't usable: this call
    then uses the process's own estimate (see _shared_failed for when Redis is left alone)."""
    if not THC_SHARED_KEY or time.monotonic() < _THC_SHARED["off_until"]:
        return None
    try:
        r = await asyncio.wait_for(_thc_redis().eval(script, 1, THC_SHARED_KEY, *args), SHARED_TIMEOUT)
        _THC_SHARED["slow_since"] = 0.0
        return r.decode() if isinstance(r, bytes) else str(r)
    except Exception as exc:
        _shared_failed(_THC_SHARED, exc, "thc")
        return None


async def _thc_claim(reserve: Optional[float]) -> Optional[float]:
    """Before a THC request. None: go ahead (a token is claimed). A number: the allowance estimate,
    below `reserve` (nothing claimed). reserve=None always goes (an API caller's first page)."""
    floor = -1e9 if reserve is None else reserve
    r = await _thc_shared(_THC_CLAIM_LUA, repr(_wall()), repr(THC_REFILL_PER_S), repr(float(floor)))
    if r and r != "none":
        est = float(r.split(":", 1)[1])
        if r.startswith("low:"):
            return est
        _THC_SEEN.update(rem=est - 1, t=_clock())
        return None
    est = _thc_estimate()
    if est is None:
        return None
    if est < floor:
        return est
    _THC_SEEN.update(rem=est - 1, t=_clock())      # claim, so pagers checking right after see it
    return None


async def _thc_note(rem: int) -> None:
    _THC_SEEN.update(rem=rem, t=_clock())
    await _thc_shared(_THC_NOTE_LUA, str(int(rem)), repr(_wall()))


_TRANSIENT = (httpx.ConnectTimeout, httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError)
_BOT_FETCH_SEMS = weakref.WeakKeyDictionary()      # event loop -> semaphore


def _bot_fetch_sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    s = _BOT_FETCH_SEMS.get(loop)
    if s is None:
        s = _BOT_FETCH_SEMS[loop] = asyncio.Semaphore(BOT_FETCH_CONCURRENCY)
    return s


async def _fetch(send):
    """One request to a shared source (send() makes it): bots wait for a turn
    (BOT_FETCH_CONCURRENCY per worker); connection failures are retried twice, after about 1 s
    and 2 s. Anything else, and the third failure, goes to the caller as before."""
    for attempt in range(FETCH_RETRIES + 1):
        try:
            if _CALLER.get() == "bot":
                async with _bot_fetch_sem():
                    return await send()
            return await send()
        except _TRANSIENT:
            if attempt >= FETCH_RETRIES:
                raise
            await asyncio.sleep(1.0 + attempt + secrets.randbelow(500) / 1000)


# Crawlers' next free RapidDNS slot (wall time), shared by every process through one Redis key.
# KEYS[1] = that time; ARGV = now, seconds, mode, a crawler's longest wait. Modes: "wait" (a
# crawler takes the next slot: returns how long to wait, or "skip"), "push" (someone else goes now:
# crawlers' next slot moves back one spacing), "backoff" (a 429: no crawler before now + seconds).
_RAPIDDNS_SLOT_LUA = """
local now = tonumber(ARGV[1])
local nxt = tonumber(redis.call('GET', KEYS[1]) or '0')
if nxt < now then nxt = now end
if ARGV[3] == 'wait' then
  if nxt - now > tonumber(ARGV[4]) then return 'skip' end
  redis.call('SET', KEYS[1], tostring(nxt + tonumber(ARGV[2])), 'EX', 3600)
  return tostring(nxt - now)
end
if ARGV[3] == 'push' then
  redis.call('SET', KEYS[1], tostring(nxt + tonumber(ARGV[2])), 'EX', 3600)
  return '0'
end
local b = now + tonumber(ARGV[2])
if b > nxt then redis.call('SET', KEYS[1], tostring(b), 'EX', 3600) end
return '0'
"""
_RAPIDDNS_LOCAL = {"next": 0.0}
_RAPIDDNS_SHARED = {"off_until": 0.0, "slow_since": 0.0}


async def _rapiddns_slot(mode: str, secs: float) -> str:
    """Run one step of the crawlers' RapidDNS schedule (see _RAPIDDNS_SLOT_LUA): on the shared
    key, or this process's own copy when Redis isn't usable (see _shared_failed)."""
    if RAPIDDNS_SHARED_KEY and time.monotonic() >= _RAPIDDNS_SHARED["off_until"]:
        try:
            r = await asyncio.wait_for(_thc_redis().eval(
                _RAPIDDNS_SLOT_LUA, 1, RAPIDDNS_SHARED_KEY, repr(_wall()), repr(float(secs)), mode,
                repr(float(RAPIDDNS_BOT_MAX_WAIT))), SHARED_TIMEOUT)
            _RAPIDDNS_SHARED["slow_since"] = 0.0
            return r.decode() if isinstance(r, bytes) else str(r)
        except Exception as exc:
            _shared_failed(_RAPIDDNS_SHARED, exc, "rapiddns")
    now = _wall()
    nxt = max(_RAPIDDNS_LOCAL["next"], now)
    if mode == "wait":
        if nxt - now > RAPIDDNS_BOT_MAX_WAIT:
            return "skip"
        _RAPIDDNS_LOCAL["next"] = nxt + secs
        return repr(nxt - now)
    if mode == "push":
        _RAPIDDNS_LOCAL["next"] = nxt + secs
        return "0"
    _RAPIDDNS_LOCAL["next"] = max(nxt, now + secs)
    return "0"


async def _rapiddns_turn() -> bool:
    """Before a RapidDNS request. A crawler waits for its slot (one every RAPIDDNS_BOT_SPACING s
    across the server); everyone else goes at once and moves crawlers' next slot back. False: a
    crawler would wait more than RAPIDDNS_BOT_MAX_WAIT, so it skips RapidDNS this time."""
    if _CALLER.get() == "bot":
        r = await _rapiddns_slot("wait", RAPIDDNS_BOT_SPACING)
        if r == "skip":
            return False
        wait = float(r)
        if wait > 0:
            await asyncio.sleep(wait)
        return True
    await _rapiddns_slot("push", RAPIDDNS_BOT_SPACING)
    return True


def _retry_pause(r) -> float:
    """How long to wait after a 429: Retry-After when given (5 to 60 s), else RAPIDDNS_RETRY_PAUSE
    plus up to 10 s of jitter, so lookups limited together don't all come back at once."""
    ra = (r.headers.get("retry-after") or "").strip()
    if ra.isdigit():
        return min(60.0, max(5.0, float(ra)))
    return RAPIDDNS_RETRY_PAUSE + secrets.randbelow(10000) / 1000


def _late_pause(r) -> float:
    """How long to wait before the last try (everyone but crawlers, after two 429s): at least
    RAPIDDNS_LATE_PAUSE plus up to 45 s, spread so a burst's lookups come back one by one."""
    return max(_retry_pause(r), RAPIDDNS_LATE_PAUSE + secrets.randbelow(45000) / 1000)


# Domains whose apex has wildcard DNS, as the brute-force probe found (domain -> time seen).
_APEX_WILDCARD: dict = {}


def _mark_wildcard(domain: str) -> None:
    if len(_APEX_WILDCARD) > 2000:
        cutoff = _clock() - 3600
        for d in [d for d, t in _APEX_WILDCARD.items() if t < cutoff] or list(_APEX_WILDCARD)[:1000]:
            _APEX_WILDCARD.pop(d, None)
    _APEX_WILDCARD[domain] = _clock()


async def _src_thc(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """THC passive-DNS API, 100 names a page via next_page_state. Names land in `out` page by
    page, so a fast snapshot already carries the first pages (the rest is finished in the
    background). THC allows a burst of 250 requests per IP, refilled about one every 2 s.
    Before each page (and before the first one, for bots) the worker's estimate of the allowance
    is checked against the caller's reserve; below it, paging pauses for the refill instead of
    stopping, within a wait budget: THC_RESERVE / THC_DEEP_WAIT for API callers, people and the
    monitor, THC_RESERVE_BOT / THC_DEEP_WAIT_BOT for bots, so bots only use spare allowance and
    API callers and people always find some left. A 429 is waited out the same way. At most
    THC_MAX_PAGES pages. Past THC_WILDCARD_PAGES on a domain with wildcard DNS, THC_RESERVE_WILDCARD
    and the bot budget apply (above the API reserve, below the bot reserve). A 5xx is retried after a few seconds (THC_5XX_RETRIES in
    a row); connection failures are retried by _fetch."""
    bot = _CALLER.get() == "bot"
    reserve = THC_RESERVE_BOT if bot else THC_RESERVE
    budget = THC_DEEP_WAIT_BOT if bot else THC_DEEP_WAIT
    spare_only = bot
    seen = getattr(out, "seen", None)
    pages, state, why, left, waited = 0, None, "", "", 0.0
    fails_5xx = 0
    started = _clock()
    try:
        while pages < THC_MAX_PAGES:
            if not spare_only and pages >= THC_WILDCARD_PAGES and domain in _APEX_WILDCARD:
                spare_only = True                    # wildcard domain: spare allowance only from here
                reserve, budget = THC_RESERVE_WILDCARD, THC_DEEP_WAIT_BOT
            est = await _thc_claim(reserve if (pages > 0 or bot) else None)
            if est is not None:
                if _clock() - started >= budget:
                    why = "allowance low"
                    break
                # jitter, so pagers waiting side by side don't all resume at the same moment
                pause = max(2.0, (reserve + 10 - est) / THC_REFILL_PER_S) + secrets.randbelow(3000) / 1000
                waited += pause
                await asyncio.sleep(pause)
                continue
            body = {"domain": domain, "limit": THC_PAGE_SIZE}
            if state:
                body["page_state"] = state
            r = await _fetch(lambda: client.post(THC_URL, json=body, timeout=THC_TIMEOUT,
                                                 headers={"User-Agent": "domain-intel/0.5 (+https://oti-labs.com)"}))
            rem = r.headers.get("x-ratelimit-remaining", "")
            if r.status_code == 429:
                await _thc_note(0)
                if _clock() - started < budget:
                    waited += 30
                    await asyncio.sleep(30)          # wait for THC's refill, then ask again
                    continue
                why = "rate-limited"
                break
            if rem.isdigit():
                await _thc_note(int(rem))
                left = rem
            if r.status_code >= 500 and fails_5xx < THC_5XX_RETRIES and _clock() - started < budget:
                fails_5xx += 1
                pause = 2.0 * fails_5xx + secrets.randbelow(2000) / 1000
                waited += pause
                await asyncio.sleep(pause)               # THC busy or briefly down: ask again
                continue
            if r.status_code != 200:
                why = f"status {r.status_code}"
                break
            fails_5xx = 0
            data = r.json()
            items = data.get("domains") or []
            pages += 1
            try:
                out.pages = pages                    # read by the interim live split
            except AttributeError:
                pass
            for it in items:
                name = (it.get("domain") or "").strip().lstrip("*.").lower().rstrip(".")
                _add(out, name, domain)
                if seen is not None and it.get("last_seen_on"):
                    seen[name] = str(it["last_seen_on"])
            state = data.get("next_page_state")
            if not state or not items:
                break
        else:
            if state:
                why = "page cap"
    except Exception as exc:
        why = type(exc).__name__
    log.info("subdomain_thc domain=%s caller=%s pages=%d names=%d left=%s secs=%.0f waited=%.0f stop=%s%s",
             domain, _CALLER.get(), pages, len(out), left or "?", _clock() - started, waited, why or "done",
             " wildcard" if domain in _APEX_WILDCARD else "")
    if pages == 0:
        return "thc rate-limited" if why in ("rate-limited", "allowance low") else f"thc unavailable: {why or 'no data'}"
    return f"thc ok +{len(out)}"


async def _src_certspotter_budgeted(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Cert Spotter with an account key: at most CERTSPOTTER_HOURLY queries an hour across
    workers (Redis counter); without a key (self-hosters' opt-in) no budget is kept."""
    if CERTSPOTTER_KEY:
        try:
            from app.cache import get_client
            c = get_client()
            k = "subdomains:certspotter:" + time.strftime("%Y%m%d%H", time.gmtime())
            n = await c.incr(k)
            if n == 1:
                await c.expire(k, 7200)
            if n > CERTSPOTTER_HOURLY:
                return "certspotter skipped: hourly budget used"
        except Exception as e:
            return f"certspotter skipped: budget check failed ({type(e).__name__})"
    return await _src_certspotter(client, domain, out)


def _certspotter_headers() -> dict:
    h = {"User-Agent": "domain-intel/0.5"}
    if CERTSPOTTER_KEY:
        h["Authorization"] = f"Bearer {CERTSPOTTER_KEY}"
    return h


async def _src_crtsh(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query crt.sh certificate transparency log."""
    try:
        r = await client.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=CRT_TIMEOUT,
            headers={"User-Agent": "domain-intel/0.3"},
        )
        if r.status_code != 200:
            return f"crt.sh status {r.status_code}"
        try:
            entries = r.json()
        except Exception:
            return "crt.sh non-json response"
        if not isinstance(entries, list):
            return "crt.sh unexpected shape"
        before = len(out)
        for e in entries:
            name = e.get("name_value") or ""
            for n in name.splitlines():
                _add(out, n, domain)
            _add(out, e.get("common_name") or "", domain)
        return f"crt.sh ok +{len(out) - before}"
    except Exception as exc:
        return f"crt.sh {type(exc).__name__}: {exc}"


async def _src_certspotter(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query Cert Spotter (SSLMate). Off unless CERTSPOTTER_API_KEY is set or it is named in
    SUBDOMAINS_EXTRA_SOURCES; with a key it uses the account."""
    try:
        r = await client.get(
            "https://api.certspotter.com/v1/issuances",
            params={
                "domain": domain,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
            timeout=CERTSPOTTER_TIMEOUT,
            headers=_certspotter_headers(),
        )
        if r.status_code == 429:
            return "certspotter rate-limited"
        if r.status_code != 200:
            return f"certspotter status {r.status_code}"
        try:
            entries = r.json()
        except Exception:
            return "certspotter non-json"
        if not isinstance(entries, list):
            return "certspotter unexpected shape"
        before = len(out)
        for e in entries:
            for n in (e.get("dns_names") or []):
                _add(out, n, domain)
        return f"certspotter ok +{len(out) - before}"
    except Exception as exc:
        return f"certspotter {type(exc).__name__}: {exc}"


async def _src_hackertarget(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query hackertarget hostsearch (passive DNS, free tier — 50/day/IP)."""
    try:
        r = await client.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=HACKERTARGET_TIMEOUT,
            headers={"User-Agent": "domain-intel/0.3"},
        )
        if r.status_code != 200:
            return f"hackertarget status {r.status_code}"
        text = r.text or ""
        low = text.lower()
        if "error" in low or "api count" in low or "upgrade" in low:
            return f"hackertarget limited: {text[:80]}"
        before = len(out)
        for line in text.splitlines():
            host = line.split(",", 1)[0].strip()
            _add(out, host, domain)
        return f"hackertarget ok +{len(out) - before}"
    except Exception as exc:
        return f"hackertarget {type(exc).__name__}: {exc}"


async def _src_otx(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query AlienVault OTX passive DNS. Requires OTX_API_KEY env var."""
    if not OTX_KEY:
        return "otx skipped: no OTX_API_KEY"
    try:
        r = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=OTX_TIMEOUT,
            headers={"X-OTX-API-KEY": OTX_KEY, "User-Agent": "domain-intel/0.3"},
        )
        if r.status_code == 429:
            return "otx rate-limited"
        if r.status_code != 200:
            return f"otx status {r.status_code}"
        try:
            data = r.json()
        except Exception:
            return "otx non-json"
        records = data.get("passive_dns") or []
        if not isinstance(records, list):
            return "otx unexpected shape"
        before = len(out)
        for rec in records:
            _add(out, rec.get("hostname") or "", domain)
        return f"otx ok +{len(out) - before}"
    except Exception as exc:
        return f"otx {type(exc).__name__}: {exc}"


async def _src_virustotal(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query VirusTotal v3 subdomains endpoint, paginating up to 3 pages (≤120
    results) via the meta.cursor. Free tier is 4 req/min / 500/day, so 3 pages
    per lookup is well within budget at our traffic. Requires VT_API_KEY."""
    if not VT_KEY:
        return "virustotal skipped: no VT_API_KEY"
    before = len(out)
    try:
        cursor = None
        for page in range(3):
            params = {"limit": "40"}
            if cursor:
                params["cursor"] = cursor
            r = await client.get(
                f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                params=params, timeout=VT_TIMEOUT,
                headers={"x-apikey": VT_KEY, "User-Agent": "domain-intel/0.4"},
            )
            if r.status_code != 200:
                # first page failed = real failure; later page = keep what we got
                if page == 0:
                    return "virustotal rate-limited" if r.status_code == 429 else f"virustotal status {r.status_code}"
                break
            data = r.json()
            for it in (data.get("data") or []):
                _add(out, it.get("id") or "", domain)
            cursor = (data.get("meta") or {}).get("cursor")
            if not cursor:
                break
        return f"virustotal ok +{len(out) - before}"
    except Exception as exc:
        if len(out) > before:
            return f"virustotal ok +{len(out) - before}"
        return f"virustotal {type(exc).__name__}: {exc}"


async def _src_rapiddns(client: httpx.AsyncClient, domain: str, out: set) -> str:
    """Query rapiddns.io: free, keyless passive DNS (an HTML table). It answers 429 to bursts, so
    crawlers' requests are spaced server-wide (_rapiddns_turn) and a 429 is retried once after a
    pause, and for everyone but crawlers once more about two minutes later (_late_pause); a
    lookup's first answer then shows rapiddns as enriching, and the names reach the full result."""
    tries = RAPIDDNS_429_RETRIES + 1 + (1 if RAPIDDNS_LATE_PAUSE > 0 and _CALLER.get() != "bot" else 0)
    for attempt in range(tries):
        if not await _rapiddns_turn():
            return "rapiddns skipped: crawler turns busy"
        try:
            r = await _fetch(lambda: client.get(
                f"https://rapiddns.io/subdomain/{domain}?full=1",
                timeout=RAPIDDNS_TIMEOUT,
                headers={"User-Agent": "Mozilla/5.0 (compatible; domain-intel/0.4; +https://oti-labs.com)"},
            ))
        except Exception as exc:
            return f"rapiddns {type(exc).__name__}: {exc}"
        if r.status_code == 429:
            await _rapiddns_slot("backoff", RAPIDDNS_BOT_BACKOFF)
            log.info("subdomain_rapiddns_429 domain=%s caller=%s attempt=%s", domain, _CALLER.get(), attempt + 1)
            if attempt < tries - 1:
                await asyncio.sleep(_retry_pause(r) if attempt < RAPIDDNS_429_RETRIES else _late_pause(r))
            continue
        if r.status_code != 200:
            return f"rapiddns status {r.status_code}"
        before = len(out)
        for m in re.findall(rf"([a-zA-Z0-9_\-.]+\.{re.escape(domain)})\b", r.text):
            _add(out, m, domain)
        return f"rapiddns ok +{len(out) - before}"
    return "rapiddns rate-limited"


async def _src_subfinder(domain: str, out: set) -> str:
    """Run subfinder (external binary) as a comprehensive passive aggregator.
    Subprocess, bounded by -max-time + an asyncio hard-kill. Slow by design — it
    lands in the background-enrich path, making the cached/second lookup complete."""
    if not os.path.exists(SUBFINDER_BIN):
        return "subfinder skipped: not installed"
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            SUBFINDER_BIN, "-d", domain, "-silent", "-duc",
            "-timeout", SUBFINDER_SRC_TO, "-max-time", SUBFINDER_MAXTIME,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=SUBFINDER_HARD_KILL)
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
            return "subfinder timeout"
        before = len(out)
        added = 0
        for line in stdout.decode(errors="ignore").splitlines():
            name = line.strip().lower()
            if not name:
                continue
            _add(out, name, domain)
            added += 1
            if added >= SUBFINDER_PARSE_CAP:
                break
        return f"subfinder ok +{len(out) - before}"
    except Exception as exc:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        return f"subfinder {type(exc).__name__}: {exc}"


async def _resolve_one(resolver, name: str) -> Optional[str]:
    """Resolve a single hostname; return name on success, None on NXDOMAIN/timeout.

    Queries A then CNAME only — an A query already follows CNAME chains, so this
    pair catches essentially every resolvable subdomain (A-backed hosts AND
    CNAME-to-SaaS records). AAAA is dropped: hosts with ONLY an AAAA record and
    no A or CNAME are vanishingly rare, and dropping it cuts per-name DNS work
    ~33% on the dominant NXDOMAIN case, keeping the always-on floor fast under
    concurrent load."""
    for rtype in ("A", "CNAME"):
        try:
            await resolver.resolve(name, rtype)
            return name
        except Exception:
            continue
    return None


def _pool():
    """(servers, port) to use now: the configured resolver, or the public pool while the
    configured one is in its back-off after a failure (and always when none is configured)."""
    if _CUSTOM_RESOLVERS and time.time() >= _POOL["bad_until"]:
        return _RESOLVERS, _RESOLVER_PORT
    return _public(), 53


def _public() -> list:
    """The public addresses in use (all of them until the first probe; see _probe_public)."""
    return _PUB["ok"]


def _check_public() -> None:
    """Start a probe of the public addresses in the background, at most every PUBLIC_RECHECK s."""
    now = time.time()
    if now - _PUB["checked"] < PUBLIC_RECHECK:
        return
    _PUB["checked"] = now
    _PUB["task"] = asyncio.ensure_future(_probe_public())


async def _probe_public() -> None:
    """Each public address gets 2 well-known names; an answer (NXDOMAIN too) means it is
    reachable. An address that doesn't answer leaves the pool for PUBLIC_BAD_HOLD s and comes back
    when it has answered every probe since (at least PUBLIC_GOOD_PROBES). If fewer than
    PUBLIC_MIN_OK addresses are usable, the full list is kept (trouble on our side)."""
    async def one(srv):
        r = _make_resolver(1.5, servers=([srv], 53))
        res = await asyncio.gather(*[_resolve_full(r, n) for n in ("one.one.one.one", "dns.google")])
        return srv, any(x[0] in ("ok", "nx") for x in res)
    try:
        res = await asyncio.gather(*[one(s) for s in _PUBLIC_RESOLVERS])
    except Exception as exc:
        log.warning("subdomain_public_probe_err error=%s", type(exc).__name__)
        return
    now = _wall()
    for srv, good in res:
        if good:
            _PUB["streak"][srv] = _PUB["streak"].get(srv, 0) + 1
        else:
            _PUB["streak"][srv] = 0
            _PUB["bad_until"][srv] = now + PUBLIC_BAD_HOLD
    ok = [srv for srv, good in res if good]
    usable = [srv for srv in _PUBLIC_RESOLVERS if srv in ok and (
        srv not in _PUB["bad_until"]
        or (now >= _PUB["bad_until"][srv] and _PUB["streak"].get(srv, 0) >= PUBLIC_GOOD_PROBES))]
    new = usable if len(usable) >= PUBLIC_MIN_OK else list(_PUBLIC_RESOLVERS)
    log.info("subdomain_public_probe answering=%d/%d not_answering=%s held=%s in_pool=%d", len(ok),
             len(_PUBLIC_RESOLVERS), ",".join(x for x in _PUBLIC_RESOLVERS if x not in ok) or "none",
             ",".join(x for x in ok if x not in usable) or "none", len(new))
    if new != _PUB["ok"]:
        log.warning("subdomain_public_resolvers in_pool=%d/%d left_out=%s", len(new), len(_PUBLIC_RESOLVERS),
                    ",".join(x for x in _PUBLIC_RESOLVERS if x not in new) or "none")
    _PUB["ok"] = new


def _second_look_servers() -> list:
    ok = set(_public())
    out = [next(s for s in pair if s in ok) for pair in SECOND_LOOK_OPERATORS if any(s in ok for s in pair)]
    return out[:3]


def _resolver_failed(why: str) -> None:
    if _CUSTOM_RESOLVERS and time.time() >= _POOL["bad_until"]:
        _POOL["bad_until"] = time.time() + RESOLVER_BACKOFF
        log.warning("subdomain_resolver_fallback why=%s public_pool_for=%ss", why, RESOLVER_BACKOFF)


async def _check_resolver() -> None:
    """With a configured resolver: a quick probe (2 well-known names) at most once a minute; if
    neither resolves, use the public pool for RESOLVER_BACKOFF seconds. No-op otherwise."""
    now = time.time()
    if not _CUSTOM_RESOLVERS or now < _POOL["bad_until"] or now - _POOL["checked"] < RESOLVER_RECHECK:
        return
    _POOL["checked"] = now
    if not await _configured_ok():
        _resolver_failed("probe")


async def _configured_ok() -> bool:
    """Does the configured resolver answer 2 well-known names right now?"""
    try:
        r = _make_resolver(2.0, servers=(_RESOLVERS, _RESOLVER_PORT))
        res = await asyncio.gather(*[_resolve_full(r, n) for n in ("one.one.one.one", "dns.google")])
        return any(x[0] == "ok" for x in res)
    except Exception:
        return False


_BACKGROUND = contextvars.ContextVar("subdomains_background", default=False)
_DNS_SEMS = weakref.WeakKeyDictionary()      # event loop -> (all queries, background queries)


def _dns_sems():
    loop = asyncio.get_running_loop()
    s = _DNS_SEMS.get(loop)
    if s is None:
        s = _DNS_SEMS[loop] = (asyncio.Semaphore(DNS_MAX_INFLIGHT),
                               asyncio.Semaphore(min(DNS_MAX_BACKGROUND, DNS_MAX_INFLIGHT)))
    return s


class _CappedResolver:
    """dnspython's async resolver, with the worker's cap on queries in flight."""

    def __init__(self, inner):
        self._inner = inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def resolve(self, *args, **kwargs):
        every, background = _dns_sems()
        if _BACKGROUND.get():
            async with background:
                async with every:
                    return await self._inner.resolve(*args, **kwargs)
        async with every:
            return await self._inner.resolve(*args, **kwargs)


def _make_resolver(timeout: float = DNS_BRUTE_TIMEOUT, servers: Optional[tuple] = None):
    """A dnspython async resolver over the current pool: SUBDOMAINS_RESOLVERS when set and
    healthy, else 8 public anycast resolvers, rotated so no single one sees the full rate.
    Queries share the worker's cap (DNS_MAX_INFLIGHT, background DNS_MAX_BACKGROUND)."""
    import dns.asyncresolver
    servers, port = servers or _pool()
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = list(servers)
    r.port = port
    r.rotate = True
    r.timeout = timeout
    r.lifetime = timeout
    return _CappedResolver(r)


def _first_hop(response, name: str) -> str:
    """The first CNAME target of `name` in a DNS response ('' if none)."""
    try:
        q = name.rstrip(".").lower()
        for rrset in response.answer:
            if rrset.rdtype == 5 and rrset.name.to_text().rstrip(".").lower() == q:   # 5 = CNAME
                return str(rrset[0].target).rstrip(".").lower()
    except Exception:
        pass
    return ""


def _hop(res) -> str:
    """The first CNAME target from a _resolve_full result ('' if the name has no CNAME)."""
    return res[3] if len(res) > 3 else (res[1] or "") if len(res) > 1 else ""


async def _resolve_full(resolver, name: str):
    """('ok', cname_target, [addresses], first_cname_target) if the name resolves now (a
    dangling CNAME counts, with no addresses; cname_target is the end of the CNAME chain,
    first_cname_target its first step), ('nx',) if it doesn't exist or has no A/CNAME,
    ('timeout',) if the resolvers didn't answer in time (worth one retry)."""
    import dns.resolver
    try:
        ans = await resolver.resolve(name, "A")
        can = ans.canonical_name.to_text().rstrip(".").lower()
        if can == name:
            return ("ok", "", sorted({str(a) for a in ans}), "")
        return ("ok", can, sorted({str(a) for a in ans}), _first_hop(ans.response, name) or can)
    except dns.resolver.NXDOMAIN as e:
        try:
            can = e.canonical_name.to_text().rstrip(".").lower()
        except Exception:
            can = name
        return ("ok", can, [], can) if can != name else ("nx",)
    except dns.resolver.NoAnswer:
        pass
    except Exception:
        return ("timeout",)
    try:
        ans = await resolver.resolve(name, "CNAME")
        if len(ans):
            t = str(ans[0].target).rstrip(".").lower()
            return ("ok", t, [], t)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except Exception:
        return ("timeout",)
    return ("nx",)


def _net16(ip: str) -> str:
    return ".".join(ip.split(".")[:2])


async def _wildcard_sig(resolver, zone: str, probes: int = WILDCARD_PROBES, retry: bool = True,
                        seen_nx: Optional[list] = None):
    """What random names under `zone` resolve to. None: no wildcard (a random name doesn't
    exist). A dict: the wildcard's CNAME targets and addresses (plus their /24s when the answers
    rotate between probes), and the first CNAME target ("hop") when the catch-all is a CNAME. Some
    CNAME-less catch-alls hand every query a random address from a large frontend pool: when the
    answers rotate, WILDCARD_POOL_PROBES more probes tell a large pool (answers that rarely share
    an address; then "pool": its /16 networks and answer sizes) from a few load-balanced addresses
    (left as they were). A CNAME catch-all that gave more than one target gets the extra probes
    too, to learn its targets. "unknown": no probe got an answer and some timed out (all of them, even
    when retried slowly). seen_nx, if given, gets True appended when no probe resolved and some
    answered NXDOMAIN. "unsure" (CNAME-less catch-alls): probes timed out, so the answers seen may
    not show how the catch-all rotates. When the ones that answered agree, a slower round is asked
    first; when the pool probes got fewer than 8 answers, or answers that rarely share an address
    but fewer than 8 addresses, every address seen is kept. The names
    that pass an unsure zone's filter are asked again (_settle). Measured on one zone whose
    catch-all hands each query one of about 15 addresses: under load, 1 of 4 probes answered (the
    zone read as one fixed address), or most of the 40 pool probes timed out (it read as 3 or 4
    load-balanced addresses), and 45 to 791 catch-all names a run were counted as live hosts."""
    names = [f"{secrets.token_hex(8)}-wcprobe.{zone}" for _ in range(probes)]
    res = await asyncio.gather(*[_resolve_full(resolver, n) for n in names])
    timed_out = any(r[0] == "timeout" for r in res)
    if retry and all(r[0] == "timeout" for r in res):
        slow = _make_resolver(LIVENESS_RETRY_TIMEOUT)
        res = await asyncio.gather(*[_resolve_full(slow, n) for n in names[:2]])
        if all(r[0] == "timeout" for r in res):
            return "unknown"
    hits = [r for r in res if r[0] == "ok"]
    if not hits:
        if seen_nx is not None and any(r[0] == "nx" for r in res):
            seen_nx.append(True)
        return "unknown" if any(r[0] == "timeout" for r in res) else None
    rotating = len({tuple(r[2]) for r in hits}) > 1
    pool = None
    unsure = False
    hops = {_hop(r) for r in hits if _hop(r)}
    if retry and timed_out and not rotating and not hops:
        slow = _make_resolver(LIVENESS_RETRY_TIMEOUT)
        again = await asyncio.gather(*[_resolve_full(slow, f"{secrets.token_hex(8)}-wcprobe.{zone}")
                                       for _ in range(probes)])
        hits += [r for r in again if r[0] == "ok"]
        timed_out = any(r[0] == "timeout" for r in again)
        rotating = len({tuple(r[2]) for r in hits}) > 1
        hops = {_hop(r) for r in hits if _hop(r)}
    if (rotating and not hops) or len(hops) > 1:
        more = [f"{secrets.token_hex(8)}-wcprobe.{zone}" for _ in range(WILDCARD_POOL_PROBES)]
        allh = hits + [r for r in await asyncio.gather(*[_resolve_full(resolver, n) for n in more]) if r[0] == "ok"]
        if hops:
            hits = allh                     # learn every CNAME target the catch-all hands out
        else:
            sets = [set(r[2]) for r in allh if r[2]]
            pairs = list(itertools.combinations(sets, 2))
            shared = sum(1 for a, b in pairs if a & b) / len(pairs) if pairs else 1.0
            # A large pool: answers rarely share an address (measured: 2 to 7% of pairs on one
            # such zone, 22 to 26 addresses in 44 answers; load-balancer catch-alls share in 100%)
            if len(sets) >= 8 and len(set().union(*sets)) >= 8 and shared < 0.2:
                hits = allh
                pool = {"p16": {_net16(i) for r in hits for i in r[2] if "." in i},
                        "sizes": {len(r[2]) for r in hits if r[2]}}
            elif len(sets) < 8 or shared < 0.2:
                # Too few answers (probes timing out), or answers that rarely share an address but
                # show fewer than 8 (a pool seen through 8 to 12 answers looked like this): unsure.
                hits, unsure = allh, True
    elif timed_out and not hops:
        unsure = True
    ips = set().union(*[set(r[2]) for r in hits])
    return {"cn": {r[1] for r in hits if r[1]}, "hop": {_hop(r) for r in hits if _hop(r)}, "ips": ips,
            "nets": {i.rsplit(".", 1)[0] for i in ips if "." in i} if rotating else set(), "pool": pool,
            "unsure": unsure}


def _matches_wildcard(sig, cname: str, ips, hop: str = "") -> bool:
    """True when an answer is the wildcard's. A name with a CNAME is the catch-all's when its first
    CNAME target is one of the catch-all's (where the chain ends decides nothing: CDN edge names
    and addresses vary between queries, for real hosts and the catch-all alike). A name without a
    CNAME is the catch-all's when it has one of its addresses, or one of their /24s when the
    answers rotate. What this can't decide is settled by asking again (_settle): CNAME-less names
    in a large-pool zone, and names with a target of their own in a zone whose catch-all is a
    CNAME."""
    if not isinstance(sig, dict):
        return False
    if hop:
        return hop in sig.get("hop", ())
    if cname and cname in sig["cn"]:
        return True
    if set(ips) & sig["ips"]:
        return True
    return bool(sig["nets"]) and any(i.rsplit(".", 1)[0] in sig["nets"] for i in ips if "." in i)


def _pool_like(sig, ips) -> bool:
    """A CNAME-less answer that looks like a large-pool catch-all's: the pool's answer size, every
    address in one of the pool's /16 networks."""
    pool = sig.get("pool") if isinstance(sig, dict) else None
    return bool(pool and ips and len(ips) in pool["sizes"]
                and all(_net16(i) in pool["p16"] for i in ips if "." in i))


async def _confirm_sig(zone: str, sig, used_custom: bool):
    """Probe a zone again whose probes saw no wildcard (or only timed out): one slower round, and
    if that still only times out, the public resolvers too when a configured resolver is in use.
    A random name resolves only through a wildcard, so one round that sees one settles it; a round
    can miss it under load. If these rounds see no answer but some NXDOMAIN, the zone has no
    wildcard (a wildcard answers every name; a timeout proves nothing): a zone whose own servers
    time out on some names isn't left "unknown" (measured: a sub-zone with 2 real hosts, read as
    "unknown" in 2 of 6 runs, lost them to the apex's catch-all). At most about 5.5 s, run alongside
    the other zones' probes (measured: with the built-in retry and an unconditional public round it
    added up to 19 s to a pass)."""
    nx: list = []
    again = await _wildcard_sig(_make_resolver(LIVENESS_RETRY_TIMEOUT), zone, retry=False, seen_nx=nx)
    if again == "unknown" and used_custom:
        again = await _wildcard_sig(_make_resolver(LIVENESS_TIMEOUT, servers=(_public(), 53)), zone,
                                    retry=False, seen_nx=nx)
    if again == "unknown" and nx:
        again = None
    if isinstance(again, dict) or sig == "unknown":
        return again
    return sig


async def _reask(h: str) -> list:
    """Ask a name again through 3 public resolvers of different operators (separate caches)."""
    res = await asyncio.gather(*[_resolve_full(_make_resolver(LIVENESS_TIMEOUT, servers=([srv], 53)), h)
                                 for srv in _second_look_servers()])
    return [r for r in res if r[0] == "ok"]


def _flipped(hop: str, ips, sig, again: list) -> bool:
    """Asked again, did the name answer as the catch-all? A name with a CNAME target of its own:
    some resolver answers with one of the catch-all's targets (it was the catch-all, cached with a
    rare target). A CNAME-less name in a large-pool or unsure zone: an answer that looks like the
    pool, or two answers with no address in common. A real record answers the same everywhere."""
    if hop:
        return any(_hop(r) in sig.get("hop", ()) for r in again)
    sets = [set(ips)] + [set(r[2]) for r in again if r[2]]
    return (any(_pool_like(sig, r[2]) for r in again if not _hop(r))
            or any(not (a & b) for a, b in itertools.combinations(sets, 2)))


async def _settle(look: dict) -> set:
    """Names that passed the wildcard filter but may still be the catch-all, as
    name -> (first CNAME target, addresses, zone signature):
    - in a large-pool zone, CNAME-less: if the answer looks like the pool (_pool_like) it is the
      catch-all (DNS can't tell them apart, and asking each again doesn't settle it: public
      resolvers throttle such a burst, and some show only a few pool addresses, so a junk name can
      repeat its address by chance); otherwise it is asked again (pool networks the probes missed);
    - in a zone whose probes were unsure (timeouts), CNAME-less: asked again;
    - in a zone whose catch-all is a CNAME, with a CNAME target of their own: asked again, because
      a resolver may have cached a catch-all name with a target the probes didn't see (measured:
      36 names on one zone, whose catch-all gives a second target 3 times in 80).
    Names sharing a target (or a /16) in groups of SECOND_LOOK_GROUP+ are sampled first: all
    flipped drops the group, none keeps it, a mix asks each. At most SECOND_LOOK_CAP names are
    asked (the largest groups first); past that they are kept, and so are names that can't be
    asked again. All samples go out at once, then all remaining names at once
    (SECOND_LOOK_CONCURRENCY at a time). Returns the names to drop."""
    drop, groups = set(), {}
    for h, (hop, ips, sig) in look.items():
        if not hop and _pool_like(sig, ips):
            drop.add(h)
            continue
        key = (id(sig), hop if hop else _net16(ips[0]) if ips else "")
        groups.setdefault(key, []).append(h)
    budget = [SECOND_LOOK_CAP]
    sem = asyncio.Semaphore(SECOND_LOOK_CONCURRENCY)

    async def ask(names):
        names = names[:max(0, budget[0])]
        budget[0] -= len(names)

        async def one(h):
            async with sem:
                return h, await _reask(h)
        out = {}
        for h, again in await asyncio.gather(*[one(h) for h in names]):
            if again:
                hop, ips, sig = look[h]
                out[h] = _flipped(hop, ips, sig, again)
        return out

    ordered = sorted(groups.values(), key=len, reverse=True)
    big = [n for n in ordered if len(n) >= SECOND_LOOK_GROUP]
    # ask() takes its share of the budget before its first await, so gather keeps this order.
    seen_all = await asyncio.gather(*[ask(n[::len(n) // SECOND_LOOK_SAMPLE][:SECOND_LOOK_SAMPLE]) for n in big])
    rest = []
    for names, seen in zip(big, seen_all):
        drop |= {h for h, f in seen.items() if f}
        if len(seen) >= 3 and all(seen.values()):
            drop |= set(names)
        elif not (len(seen) >= 3 and not any(seen.values())):
            rest += [h for h in names if h not in seen]
    for names in ordered[len(big):]:
        rest += names
    drop |= {h for h, f in (await ask(rest)).items() if f}
    return drop


async def _compute_liveness(domain: str, hosts, seen: Optional[dict] = None) -> dict:
    """Resolve discovered hosts NOW and return {host: address} for the live ones (address = first
    A record, or the CNAME target for CNAME-only hosts).
    - Shallow and short names first, up to LIVENESS_BUDGET (LIVENESS_BUDGET_LOCAL on a configured
      local resolver). `seen` (THC's last-seen dates) isn't used for the order (see the constants).
    - Names that time out are retried once with a longer timeout at lower concurrency; on a
      configured resolver, names that still time out get one more try through the public pool.
    - Wildcards: the apex and each sub-zone holding 2+ answers are probed with random names; an
      answer matching the wildcard's CNAME target or addresses isn't counted as a distinct host.
      A name with a CNAME is the catch-all only if its first CNAME target is the catch-all's.
      A zone whose probes saw no wildcard (the apex, or a sub-zone with WILDCARD_RECHECK_MIN+
      answers) or only timed out is probed again after the pass (_confirm_sig). In a zone whose
      catch-all hands out random addresses from a large pool, CNAME-less answers that look like
      the pool are the catch-all; the other CNAME-less ones there and in a zone whose probes were
      unsure (timeouts), and names with a CNAME target of their own in a zone whose catch-all is a
      CNAME, are asked again (_settle). The apex itself is always kept."""
    try:
        import dns.asyncresolver  # noqa: F401
    except ImportError:
        return {}
    used_custom = _pool()[0] is _RESOLVERS and _CUSTOM_RESOLVERS
    resolver = _make_resolver(LIVENESS_TIMEOUT)
    budget = LIVENESS_BUDGET_LOCAL if used_custom else LIVENESS_BUDGET
    targets = sorted(set(hosts), key=lambda h: (h.count("."), len(h), h))[:budget]
    apex_task = asyncio.ensure_future(_wildcard_sig(resolver, domain))

    async def one(h, r, sem):
        async with sem:
            return h, await _resolve_full(r, h)

    sem = asyncio.Semaphore(LIVENESS_CONCURRENCY)
    first = await asyncio.gather(*[one(h, resolver, sem) for h in targets])
    answers = {h: (res[1], res[2], _hop(res)) for h, res in first if res[0] == "ok"}
    timeouts = [h for h, res in first if res[0] == "timeout"]
    fell_back = False
    if used_custom and len(targets) >= 20 and len(timeouts) > 0.5 * len(targets):
        # Most names timed out: either the configured resolver isn't answering (then the worker
        # uses the public pool for a while) or this zone's own DNS servers aren't (measured: one
        # domain, 874 of 874 names; switching the whole worker for that was wrong). A probe with
        # well-known names tells them apart. Either way these names get one more try on the
        # public pool (another view of the zone).
        if await _configured_ok():
            log.info("subdomain_liveness_timeouts domain=%s timeouts=%d/%d resolver=ok",
                     domain, len(timeouts), len(targets))
        else:
            _resolver_failed(f"{len(timeouts)}/{len(targets)} timeouts")
        fell_back = True
        pub = _make_resolver(LIVENESS_TIMEOUT, servers=(_public(), 53))
        again = await asyncio.gather(*[one(h, pub, sem) for h in timeouts])
        answers.update({h: (res[1], res[2], _hop(res)) for h, res in again if res[0] == "ok"})
        timeouts = [h for h, res in again if res[0] == "timeout"]
    retry = timeouts[:LIVENESS_RETRY_CAP]
    if retry:
        slow = _make_resolver(LIVENESS_RETRY_TIMEOUT)
        sem2 = asyncio.Semaphore(LIVENESS_RETRY_CONCURRENCY)
        still = []
        for h, res in await asyncio.gather(*[one(h, slow, sem2) for h in retry]):
            if res[0] == "ok":
                answers[h] = (res[1], res[2], _hop(res))
            elif res[0] == "timeout":
                still.append(h)
        got = 0
        if still and used_custom and not fell_back:
            # Names the local resolver couldn't get twice: often the zone's own servers aren't
            # answering this server's address for a while (rate limits, or the local resolver
            # backing them off), and a public resolver asks from its own. Measured over the
            # comparison domains: the public pool answered about half of them, a third local try
            # almost none.
            pub2 = _make_resolver(LIVENESS_RETRY_TIMEOUT, servers=(_public(), 53))
            for h, res in await asyncio.gather(*[one(h, pub2, sem2) for h in still]):
                if res[0] == "ok":
                    answers[h] = (res[1], res[2], _hop(res))
                    got += 1
        log.info("subdomain_liveness_retry domain=%s retried=%s public=%s public_answered=%s",
                 domain, len(retry), len(still) if used_custom and not fell_back else 0, got)
    apex_sig = await apex_task
    if fell_back and apex_sig == "unknown":
        apex_sig = await _wildcard_sig(_make_resolver(LIVENESS_TIMEOUT, servers=(_public(), 53)), domain)
    apex_confirm = None
    if not isinstance(apex_sig, dict):
        # One more probe round now that the burst is over (alongside the sub-zone probes). The
        # first round runs alongside thousands of queries and can time out or miss, and a wildcard
        # taken for "none" lets every name through (measured: one of three runs counted 5,000
        # catch-all names as live on a zone the other two filtered).
        apex_confirm = asyncio.ensure_future(_confirm_sig(domain, apex_sig, used_custom))

    dl = domain.count(".") + 1
    zcount: dict = {}
    for h in answers:
        if h.count(".") + 1 > dl + 1:
            z = h.split(".", 1)[1]
            zcount[z] = zcount.get(z, 0) + 1
    zones = sorted((z for z, n in zcount.items() if n >= 2), key=lambda z: -zcount[z])[:WILDCARD_ZONE_CAP]
    zsem = asyncio.Semaphore(20)

    zres = _make_resolver(LIVENESS_TIMEOUT)     # the current pool (after any fallback)

    async def zsig(z):
        async with zsem:
            return z, await _wildcard_sig(zres, z)

    zone_sigs = dict(await asyncio.gather(*[zsig(z) for z in zones]))
    # Zones read as "no wildcard" or "unknown" that hold several answers are probed again
    # (measured: in one of six runs a sub-zone with 116 catch-all names read as "no wildcard").
    recheck = [z for z, sg in zone_sigs.items()
               if sg == "unknown" or (sg is None and zcount[z] >= WILDCARD_RECHECK_MIN)]

    async def zconfirm(z):
        async with zsem:
            return z, await _confirm_sig(z, zone_sigs[z], used_custom)
    if recheck:
        before = sum(isinstance(zone_sigs[z], dict) for z in recheck)
        zone_sigs.update(dict(await asyncio.gather(*[zconfirm(z) for z in recheck])))
        found = sum(isinstance(zone_sigs[z], dict) for z in recheck) - before
        if found:
            log.info("subdomain_wildcard_recheck domain=%s zones=%d found=%d", domain, len(recheck), found)
    if apex_confirm is not None:
        apex_sig = await apex_confirm
    live: dict = {}
    look: dict = {}
    for h, (cname, ips, hop) in answers.items():
        if h != domain:
            parent = h.split(".", 1)[1]
            sig = zone_sigs.get(parent, apex_sig)
            if sig == "unknown":
                sig = apex_sig
            if _matches_wildcard(sig, cname, ips, hop):
                continue
            if isinstance(sig, dict) and (((sig.get("pool") or sig.get("unsure")) and not hop and ips)
                                          or (hop and sig.get("hop"))):
                look[h] = (hop, ips, sig)
        live[h] = ips[0] if ips else cname
    if look:
        moved = await _settle(look)
        for h in moved:
            live.pop(h, None)
        log.info("subdomain_wildcard_settle domain=%s candidates=%d catch_all=%d", domain, len(look), len(moved))
    return live


async def _resolve_with_ip(resolver, name: str):
    """Return (name, ip) if the host resolves right now, else None. ip is the first
    A address, or the CNAME target for A-less CNAME hosts."""
    try:
        ans = await resolver.resolve(name, "A")
        ips = sorted(str(a) for a in ans)
        if ips:
            return (name, ips[0])
    except Exception:
        pass
    try:
        ans = await resolver.resolve(name, "CNAME")
        if len(ans):
            return (name, str(ans[0].target).rstrip("."))
    except Exception:
        pass
    return None


def _collapse_pools(domain: str, hosts) -> tuple:
    """Collapse high-cardinality shared-infrastructure SUBTREES so the list isn't
    front-loaded with infrastructure noise — e.g. Cloudflare's branded nameserver
    namespace (aaron.ns.cloudflare.com AND x.kristina.ns.cloudflare.com, …). For any
    sub-zone deeper than the domain with >= POOL_MIN descendants, the WHOLE subtree
    collapses to a summary + a few representatives. Direct subdomains of the domain
    are never collapsed. Returns (kept_hosts: list, pools: list[{zone,count}])."""
    from collections import Counter
    hosts = list(hosts)
    dlabels = domain.count(".") + 1   # label count of the registered domain
    # Tally descendants for every candidate pool-zone (ancestor zones deeper than the domain).
    zone_count: Counter = Counter()
    for h in hosts:
        labels = h.split(".")
        for i in range(1, len(labels) - dlabels):
            zone_count[".".join(labels[i:])] += 1
    # Choose pool roots shallowest-first, skipping zones already inside a chosen root,
    # so a whole namespace (ns.cloudflare.com) collapses once at the top.
    chosen: list = []
    for zone, cnt in sorted(zone_count.items(), key=lambda kv: (kv[0].count("."), kv[0])):
        if cnt < POOL_MIN:
            continue
        if any(zone == r or zone.endswith("." + r) for r in chosen):
            continue
        chosen.append(zone)
    if not chosen:
        return hosts, []
    drop = set()
    pools = []
    for root in chosen:
        children = sorted(h for h in hosts if h.endswith("." + root))
        if len(children) < POOL_MIN:
            continue
        reps = set(children[:POOL_KEEP])
        drop.update(c for c in children if c not in reps)
        pools.append({"zone": "*." + root, "count": len(children)})
    kept = [h for h in hosts if h not in drop]
    pools.sort(key=lambda p: -p["count"])
    return kept, pools


class _Found(set):
    """One source's names; .retry holds brute-force names that timed out, .seen THC's
    last-seen date per name."""
    def __init__(self, *a):
        super().__init__(*a)
        self.retry = []
        self.seen = {}
        self.pages = 0


async def _src_dns_bruteforce(domain: str, out: set) -> str:
    """Always-on DNS bruteforce (base + learned wordlist) over the resolver pool. Skipped when
    the zone has a wildcard: every name would "resolve", so the list can't tell real from fake."""
    try:
        import dns.asyncresolver  # noqa: F401
    except ImportError:
        return "dns-brute skipped: dnspython not installed"
    resolver = _make_resolver(DNS_BRUTE_TIMEOUT)
    probes = [f"{secrets.token_hex(10)}-wildcardprobe.{domain}" for _ in range(3)]
    probe_hits = await asyncio.gather(*[_resolve_one(resolver, p) for p in probes], return_exceptions=True)
    if any(isinstance(h, str) and h for h in probe_hits):
        _mark_wildcard(domain)
        return "dns-brute skipped: wildcard DNS detected (CT/passive sources still apply)"
    names = [f"{word}.{domain}" for word in _WORDS]
    sem = asyncio.Semaphore(DNS_BRUTE_CONCURRENCY)

    async def guarded(name):
        async with sem:
            return name, await _resolve_full(resolver, name)

    # Names that timed out (public resolvers throttle bursts) go to out.retry; the background
    # pass re-checks them with the liveness retry, so a timeout doesn't lose a host.
    retry = getattr(out, "retry", None)
    for r in await asyncio.gather(*[guarded(n) for n in names], return_exceptions=True):
        if isinstance(r, tuple):
            if r[1][0] == "ok":
                _add(out, r[0], domain)
            elif r[1][0] == "timeout" and retry is not None:
                retry.append(r[0])
    return f"dns-brute ok +{len(out)} (wordlist {len(names)})"


# --- history of discovered names ---------------------------------------------------------
def _history_conn():
    os.makedirs(os.path.dirname(HISTORY_DB) or ".", exist_ok=True)
    c = sqlite3.connect(HISTORY_DB, timeout=5)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=5000")
    c.execute("CREATE TABLE IF NOT EXISTS hosts (domain TEXT NOT NULL, host TEXT NOT NULL, "
              "first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, last_live INTEGER, "
              "PRIMARY KEY (domain, host)) WITHOUT ROWID")
    return c


def _history_load(domain: str) -> list:
    cutoff = int(time.time()) - HISTORY_MAX_AGE_DAYS * 86400
    c = _history_conn()
    try:
        rows = c.execute("SELECT host FROM hosts WHERE domain=? AND last_seen>=? ORDER BY last_seen DESC LIMIT ?",
                         (domain, cutoff, HISTORY_PER_DOMAIN)).fetchall()
        return [r[0] for r in rows]
    finally:
        c.close()


def _history_save(domain: str, observed: set, live: set) -> None:
    """Record names seen this lookup (from a source, or live now). Names only carried over from
    history keep their old last_seen, so they age out after HISTORY_MAX_AGE_DAYS."""
    if not observed:
        return
    now = int(time.time())
    c = _history_conn()
    try:
        with c:
            c.executemany(
                "INSERT INTO hosts(domain, host, first_seen, last_seen, last_live) VALUES (?,?,?,?,?) "
                "ON CONFLICT(domain, host) DO UPDATE SET last_seen=excluded.last_seen, "
                "last_live=COALESCE(excluded.last_live, hosts.last_live)",
                [(domain, h, now, now, now if h in live else None) for h in observed])
            n = c.execute("SELECT COUNT(*) FROM hosts WHERE domain=?", (domain,)).fetchone()[0]
            if n > HISTORY_PER_DOMAIN:
                c.execute("DELETE FROM hosts WHERE domain=? AND host IN (SELECT host FROM hosts WHERE domain=? "
                          "ORDER BY last_seen ASC LIMIT ?)", (domain, domain, n - HISTORY_PER_DOMAIN))
            if secrets.randbelow(200) == 0:
                c.execute("DELETE FROM hosts WHERE last_seen < ?", (now - HISTORY_MAX_AGE_DAYS * 86400,))
    finally:
        c.close()


async def _src_history(domain: str, out: set) -> str:
    if not HISTORY_DB:
        return "history skipped: off"
    try:
        names = await asyncio.to_thread(_history_load, domain)
    except Exception as exc:
        log.warning("subdomain_history_load_err domain=%s err=%s", domain, exc)
        return f"history unavailable: {type(exc).__name__}"
    for n in names:
        _add(out, n, domain)
    return f"history ok +{len(out)}"


# --- background enrichment: TLS certificate names, sub-zone words, permutations ----------
async def _tls_names(domain: str, live: dict) -> set:
    """Names from the TLS certificates of up to TLS_HOSTS live hosts (subjectAltName). Only
    certificates that validate are read; a *.zone entry contributes the zone name."""
    out: set = set()
    ctx = ssl.create_default_context()
    first = [h for h in (domain, f"www.{domain}") if h in live]
    rest = sorted((h for h in live if h not in first), key=lambda h: (h.count("."), len(h), h))
    sem = asyncio.Semaphore(TLS_CONCURRENCY)

    async def one(h):
        async with sem:
            w = None
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(h, 443, ssl=ctx, server_hostname=h), TLS_TIMEOUT)
                for kind, val in (w.get_extra_info("peercert") or {}).get("subjectAltName", ()):
                    if kind == "DNS":
                        _add(out, val.strip().lstrip("*."), domain)
            except Exception:
                pass
            finally:
                if w is not None:
                    w.close()

    await asyncio.gather(*[one(h) for h in (first + rest)[:TLS_HOSTS]])
    return out


def _expand_candidates(domain: str, live) -> list:
    dl = domain.count(".") + 1
    zones: dict = {}
    for h in live:
        if h.count(".") + 1 > dl + 1:
            z = h.split(".", 1)[1]
            zones[z] = zones.get(z, 0) + 1
    cands: list = []
    for z, n in sorted(zones.items(), key=lambda kv: (-kv[1], kv[0])):
        if n >= 2:
            cands += [f"{w}.{z}" for w in _SUBZONE_WORDS + _ENV_WORDS]
    for h in sorted(live, key=lambda h: (h.count("."), len(h), h)):
        labels = h.split(".")
        if len(labels) <= dl:
            continue
        first, rest = labels[0], ".".join(labels[1:])
        m = re.search(r"(\d+)(?!.*\d)", first)
        if m:
            n0, width = int(m.group(1)), len(m.group(1))
            cands += [first[:m.start()] + str(k).zfill(width) + first[m.end():] + "." + rest
                      for k in range(max(0, n0 - 3), n0 + 4)]
        for e in _ENV_WORDS:
            cands += [f"{first}-{e}.{rest}", f"{e}-{first}.{rest}",
                      f"{first}.{e}.{rest}" if rest == domain else f"{e}.{first}.{rest}"]
    seen, out = set(live), []
    for c in cands:
        if c not in seen and c.endswith("." + domain) and _VALID_HOST_RE.match(c):
            seen.add(c)
            out.append(c)
    return out[:EXPAND_CAP]


async def _expand(domain: str, live: dict) -> dict:
    """Try sub-zone words and permutations of live names; return {host: address} for the ones
    that resolve and don't match their zone's wildcard (zones that can't be checked are skipped)."""
    cands = _expand_candidates(domain, live)
    if not cands:
        return {}
    resolver = _make_resolver(DNS_BRUTE_TIMEOUT)
    sem = asyncio.Semaphore(EXPAND_CONCURRENCY)

    async def one(c):
        async with sem:
            return c, await _resolve_full(resolver, c)

    hits = {c: (r[1], r[2], _hop(r)) for c, r in await asyncio.gather(*[one(c) for c in cands]) if r[0] == "ok"}
    if not hits:
        return {}
    parents = sorted({h.split(".", 1)[1] for h in hits})[:WILDCARD_ZONE_CAP]
    psem = asyncio.Semaphore(20)

    async def psig(p):
        async with psem:
            return p, await _wildcard_sig(resolver, p)

    sigs = dict(await asyncio.gather(*[psig(p) for p in parents]))
    per_parent: dict = {}
    for h in hits:
        per_parent[h.split(".", 1)[1]] = per_parent.get(h.split(".", 1)[1], 0) + 1
    used_custom = _pool()[0] is _RESOLVERS and _CUSTOM_RESOLVERS

    async def pconfirm(p):
        async with psem:
            return p, await _confirm_sig(p, sigs[p], used_custom)
    recheck = [p for p, sg in sigs.items()
               if sg == "unknown" or (sg is None and per_parent[p] >= WILDCARD_RECHECK_MIN)]
    if recheck:
        sigs.update(dict(await asyncio.gather(*[pconfirm(p) for p in recheck])))
    out: dict = {}
    look: dict = {}
    for h, (cname, ips, hop) in hits.items():
        p = h.split(".", 1)[1]
        if p not in sigs or sigs[p] == "unknown" or _matches_wildcard(sigs[p], cname, ips, hop):
            continue
        sg = sigs[p]
        if isinstance(sg, dict) and (((sg.get("pool") or sg.get("unsure")) and not hop and ips)
                                     or (hop and sg.get("hop"))):
            look[h] = (hop, ips, sg)
        out[h] = ips[0] if ips else cname
    for h in await _settle(look):
        out.pop(h, None)
    return out


async def _enrich(domain: str, sets: dict, results_by_name: dict, live_map: dict) -> None:
    """TLS certificate names and permutations, added to `sets`, `results_by_name` and `live_map`."""
    if not EXPAND_ON or not live_map:
        return
    try:
        known = set().union(*sets.values())
        tls = await _tls_names(domain, live_map)
        sets["tls-certs"] = tls
        results_by_name["tls-certs"] = f"tls-certs ok +{len(tls)}"
        if tls - known:
            live_map.update(await _compute_liveness(domain, tls - known))
        exp = await _expand(domain, live_map)
        sets["permutations"] = set(exp)
        results_by_name["permutations"] = f"permutations ok +{len(exp)}"
        live_map.update(exp)
    except Exception as e:
        log.warning("subdomain_enrich_extra_err domain=%s err=%s", domain, e)


async def _finish(domain: str, sets: dict, results_by_name: dict, limit: int) -> dict:
    """Liveness + enrichment + history on everything found; returns the full tiered result."""
    brute = sets.get("dns-brute")
    retry = list(getattr(brute, "retry", None) or [])
    seen: dict = {}
    for st in sets.values():
        seen.update(getattr(st, "seen", None) or {})
    live_map = await _compute_liveness(domain, set().union(*sets.values()) | set(retry), seen)
    if retry:
        got = {h for h in retry if h in live_map}
        brute.update(got)
        if got and str(results_by_name.get("dns-brute", "")).startswith("dns-brute ok"):
            results_by_name["dns-brute"] = f"dns-brute ok +{len(brute)} (timeouts retried {len(retry)})"
    await _enrich(domain, sets, results_by_name, live_map)
    if HISTORY_DB:
        observed = set().union(*[s for n, s in sets.items() if n != "history"]) | set(live_map)
        try:
            await asyncio.to_thread(_history_save, domain, observed, set(live_map))
        except Exception as e:
            log.warning("subdomain_history_save_err domain=%s err=%s", domain, e)
    return _assemble(domain, set().union(*sets.values()), results_by_name, [], limit, live_map=live_map)


def _clean_source(entry: str) -> str:
    """Normalize a raw per-source status into a clean, uniform label with no
    upstream marketing/error text. Powers the public `sources_used` field and the
    UI source chips. Examples:
        'rapiddns ok +35'                                  -> 'rapiddns: 35 found'
        'crt.sh pending (enriching in background)'         -> 'crt.sh: enriching'
        'hackertarget limited: API count exceeded - ...'   -> 'hackertarget: rate-limited'
        'subfinder skipped: not installed'                 -> 'subfinder: skipped'
        'otx ReadTimeout: ...' / 'crt.sh status 502'       -> 'otx: unavailable'
    """
    parts = str(entry).split(None, 1)
    name = parts[0] if parts else "?"
    rest = (parts[1] if len(parts) > 1 else "").lower()
    m = re.search(r"\+(\d+)", str(entry))
    if rest.startswith("ok"):
        return f"{name}: {m.group(1) if m else '0'} found"
    if "pending" in rest or "enrich" in rest:
        return f"{name}: enriching"
    if "rate" in rest or "limited" in rest or "count exceeded" in rest or " 429" in rest:
        return f"{name}: rate-limited"
    if "skip" in rest or "not installed" in rest or ("no " in rest and "key" in rest):
        return f"{name}: skipped"
    return f"{name}: unavailable"


def sources_enriching(sources_used) -> bool:
    """True if any source in a cleaned `sources_used` list is still enriching."""
    return any("enriching" in str(s) for s in (sources_used or []))


def _assemble(domain: str, found: set, results_by_name: dict,
              pending_names: list, limit: int,
              live_map: Optional[dict] = None, liveness_pending: bool = False) -> dict:
    """Build the response dict from whatever sources have reported so far.

    results_by_name maps source-name -> result string OR Exception (completed).
    pending_names lists sources still running (marked accordingly).
    live_map (optional): host -> resolved IP for hosts confirmed live NOW; when
    present the output is tiered into `live` vs historical. liveness_pending marks
    that the background liveness pass hasn't run yet (keeps consumers polling).
    """
    sources_used: list = []
    failed_msgs: list = []
    for name, res in results_by_name.items():
        if isinstance(res, Exception):
            clean = _clean_source(f"{name} {type(res).__name__}: {res}")
            sources_used.append(clean)
            failed_msgs.append(clean)
        else:
            sources_used.append(_clean_source(res))
            # Source reported failure if "ok" and "skipped" both absent
            if "ok" not in res and "skipped" not in res:
                failed_msgs.append(_clean_source(res))
    for name in pending_names:
        sources_used.append(_clean_source(f"{name} pending"))
    if liveness_pending:
        sources_used.append("liveness: enriching")

    # Hard error (not cached, so the next lookup retries) only when nothing was found,
    # nothing is still running and every passive source failed.
    passive = [n for n in results_by_name if n not in _LOCAL_SOURCES]
    passive_ok = any(isinstance(results_by_name[n], str) and " ok" in results_by_name[n] for n in passive)
    if not found and not pending_names and passive and not passive_ok:
        return {
            "error": "all subdomain sources failed",
            "domain": domain,
            "sources_used": sources_used,
            "subdomains": [],
            "count": 0,
            "returned": 0,
        }

    # Drop shared-infrastructure pool noise (e.g. *.ns.cloudflare.com).
    clean_hosts, pools = _collapse_pools(domain, found)
    total = len(clean_hosts)

    # Tier into live (resolves now) vs historical when liveness is available, and
    # order live-first so the capped/visible portion leads with the useful hosts.
    if live_map is not None:
        live_hosts = sorted(h for h in clean_hosts if h in live_map)
        hist_hosts = sorted(h for h in clean_hosts if h not in live_map)
        live_count = len(live_hosts)
        ordered = live_hosts + hist_hosts
    else:
        live_hosts = []
        live_count = None
        ordered = sorted(clean_hosts)

    returned = ordered[:limit]
    result = {
        "count":        total,
        "live_count":   live_count,
        "returned":     len(returned),
        "subdomains":   returned,
        "sources_used": sources_used,
    }
    if live_map is not None:
        result["live"] = [{"host": h, "ip": live_map.get(h, "")} for h in live_hosts][:LIVE_CAP]
    if pools:
        result["pools"] = pools
    # Only surface warnings when coverage is genuinely low.
    if total < LOW_COVERAGE_THRESHOLD and failed_msgs:
        result["warnings"] = failed_msgs
    return result


# Write a value only while the cached one is missing or still enriching: an interim result must
# never replace a full one, whichever worker wrote it. Every "still running" label in
# sources_used is "<source>: enriching", so in the stored JSON it ends in ': enriching"'.
_INTERIM_LUA = """
local v = redis.call('GET', KEYS[1])
if v and not string.find(v, ': enriching"', 1, true) then return 0 end
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
return 1
"""


async def _cache_interim(domain: str, value: dict) -> bool:
    import json
    from app.cache import TTL, _key, get_client  # lazy import avoids any import cycle
    c = get_client()
    return bool(await c.eval(_INTERIM_LUA, 1, _key("subdomains", domain),
                             json.dumps(value, default=str), int(TTL.get("subdomains", 86400))))


async def _interim(domain: str, sets: dict, results_by_name: dict, task_to_name: dict,
                   pending: set, limit: int, started: float) -> None:
    """The interim live split (see INTERIM_AFTER): waits until INTERIM_AFTER s after the lookup
    started, or until THC has paged INTERIM_THC_PAGES pages, while some source is still running;
    then runs the live check on the names known so far and caches that tiered result, marked
    enriching. Nothing is changed in the sets or results the full result is built from."""
    loop = asyncio.get_running_loop()
    thc = sets.get("thc")
    try:
        while True:
            if all(t.done() for t in pending):
                return
            if loop.time() - started >= INTERIM_AFTER:
                break
            if thc is not None and getattr(thc, "pages", 0) >= INTERIM_THC_PAGES and any(
                    task_to_name.get(t) == "thc" and not t.done() for t in pending):
                break
            await asyncio.sleep(max(0.05, min(1.0, INTERIM_AFTER - (loop.time() - started))))
        t0 = loop.time()
        names = set().union(*sets.values())
        brute = sets.get("dns-brute")
        retry = set(getattr(brute, "retry", None) or [])
        seen: dict = {}
        for st in sets.values():
            seen.update(getattr(st, "seen", None) or {})
        if _CALLER.get() == "bot":
            async with _bot_sem():
                live_map = await _compute_liveness(domain, names | retry, seen)
        else:
            live_map = await _compute_liveness(domain, names | retry, seen)
        still = [task_to_name.get(t, "?") for t in pending if not t.done()]
        if not still:
            return                                   # the full result is on its way
        rb = dict(results_by_name)
        for t in pending:
            if t.done() and not t.cancelled():
                nm = task_to_name.get(t, "?")
                try:
                    rb[nm] = t.result()
                except Exception as exc:
                    rb[nm] = exc
        found = names | {h for h in retry if h in live_map}
        value = _assemble(domain, found, rb, still, limit, live_map=live_map)
        if "error" in value:
            return
        written = await _cache_interim(domain, value)
        log.info("subdomain_interim domain=%s caller=%s after=%.0f check=%.1f names=%d live=%s waiting=%s written=%d",
                 domain, _CALLER.get(), t0 - started, loop.time() - t0, len(found),
                 value.get("live_count"), ",".join(still), int(written))
    except asyncio.CancelledError:
        log.info("subdomain_interim_cancelled domain=%s after=%.0f", domain, loop.time() - started)
        raise
    except Exception as e:
        log.warning("subdomain_interim_err domain=%s err=%s", domain, e)


async def _enrich_in_background(domain: str, sets: dict, results_by_name: dict,
                                task_to_name: dict, pending: set, limit: int,
                                client: httpx.AsyncClient, started: Optional[float] = None) -> None:
    """Await slow stragglers (deep THC paging), run liveness + enrichment + history, then write
    the full tiered result to the cache so the next lookup of this domain is complete. While it
    waits, an interim live split may be cached (see INTERIM_AFTER).
    Best-effort: the caller already has its snapshot."""
    _BACKGROUND.set(True)            # this task only: its DNS queries use the background share
    try:
        if pending:
            interim = None
            if INTERIM_AFTER > 0 and started is not None:
                interim = asyncio.ensure_future(
                    _interim(domain, sets, results_by_name, task_to_name, pending, limit, started))
            try:
                await asyncio.wait(pending)
            finally:
                if interim is not None and not interim.done():
                    interim.cancel()                 # every source is in: the full check replaces it
                if interim is not None:
                    await asyncio.wait({interim})
            for t in pending:
                name = task_to_name.get(t, "?")
                try:
                    results_by_name[name] = t.result()
                except Exception as exc:
                    results_by_name[name] = exc
        if _CALLER.get() == "bot":
            async with _bot_sem():
                full = await _finish(domain, sets, results_by_name, limit)
        else:
            full = await _finish(domain, sets, results_by_name, limit)
        if "error" not in full:
            from app.cache import set_cached  # lazy import avoids any import cycle
            await set_cached("subdomains", domain, full)
            log.info("subdomain_enrich_cached domain=%s count=%s live=%s",
                     domain, full.get("count"), full.get("live_count"))
    except Exception as e:
        log.warning("subdomain_enrich_err domain=%s err=%s", domain, e)
    finally:
        try:
            await client.aclose()
        except Exception:
            pass


_BOT_SEMS: dict = {}


def _bot_sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _BOT_SEMS.get(id(loop))
    if sem is None:
        sem = _BOT_SEMS[id(loop)] = asyncio.Semaphore(BOT_BACKGROUND_CONCURRENCY)
    return sem


def _enabled_sources() -> list:
    """Sources this server runs, in a fixed order. Optional ones need an explicit opt-in."""
    on = ["thc", "rapiddns", "history", "dns-brute"]
    extra = EXTRA_SOURCES | ({"crt.sh"} if "crtsh" in EXTRA_SOURCES else set())
    if "crt.sh" in extra:
        on.append("crt.sh")
    who = _CALLER.get()
    # Cert Spotter: never for bots; with our account key (10 an hour) only for API callers and people
    if who != "bot" and ("certspotter" in extra or (CERTSPOTTER_KEY and who in ("api", "human"))):
        on.append("certspotter")
    if "hackertarget" in extra:
        on.append("hackertarget")
    if "virustotal" in extra and VT_KEY:
        on.append("virustotal")
    if "otx" in extra and OTX_KEY:
        on.append("otx")
    if "subfinder" in extra:
        on.append("subfinder")
    return on


async def get_subdomains(domain: str, limit: int = 2000, wait: bool = False, wait_liveness: bool = False) -> dict:
    """Discover subdomains for *domain*.

    Fast mode (default): returns a snapshot once the fast sources have answered (SOFT_DEADLINE,
    plus a short grace for the brute force); deep paging, liveness and enrichment finish in the
    background and write the full result to the cache.
    wait=True (API ?wait=1): waits up to WAIT_CAP for the sources; liveness and enrichment still
    finish in the background.
    wait_liveness=True (monitoring cron): everything inline, full tiered result returned.
    """
    domain = domain.strip().lower().rstrip(".")
    started = asyncio.get_running_loop().time()
    if wait_liveness:
        wait = True
    await _check_resolver()
    _check_public()
    log.info("subdomain_lookup domain=%s caller=%s wait=%s", domain, _CALLER.get(), int(wait))

    # Not `async with`: a background straggler may still use the client after we return the
    # snapshot, so aclose() is owned by whichever path finishes last.
    client = httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=CONNECT_TIMEOUT), follow_redirects=True)
    makers = {
        "thc":          lambda s: _src_thc(client, domain, s),
        "rapiddns":     lambda s: _src_rapiddns(client, domain, s),
        "history":      lambda s: _src_history(domain, s),
        "dns-brute":    lambda s: _src_dns_bruteforce(domain, s),
        "crt.sh":       lambda s: _src_crtsh(client, domain, s),
        "certspotter":  lambda s: _src_certspotter_budgeted(client, domain, s),
        "hackertarget": lambda s: _src_hackertarget(client, domain, s),
        "virustotal":   lambda s: _src_virustotal(client, domain, s),
        "otx":          lambda s: _src_otx(client, domain, s),
        "subfinder":    lambda s: _src_subfinder(domain, s),
    }
    # Each source fills its own set (so its count in sources_used is its own); the result is
    # the union. Sets fill as sources run, so a snapshot carries partial results (THC pages).
    sets: dict = {}
    tasks: dict = {}
    for name in _enabled_sources():
        sets[name] = _Found()
        tasks[name] = asyncio.ensure_future(makers[name](sets[name]))
    task_to_name = {t: n for n, t in tasks.items()}

    done, pending = await asyncio.wait(tasks.values(), timeout=(WAIT_DEADLINE if wait else SOFT_DEADLINE))
    brute = tasks.get("dns-brute")
    if brute is not None and brute in pending:
        grace_done, _ = await asyncio.wait({brute}, timeout=BRUTE_FLOOR_GRACE)
        if brute in grace_done:
            pending = pending - {brute}
            done = done | {brute}

    results_by_name: dict = {}
    for t in done:
        name = task_to_name[t]
        try:
            results_by_name[name] = t.result()
        except Exception as exc:
            results_by_name[name] = exc

    if wait:
        if pending:
            cap = None if wait_liveness else max(0.0, WAIT_CAP - (asyncio.get_running_loop().time() - started))
            more, pending = await asyncio.wait(pending, timeout=cap)
            for t in more:
                nm = task_to_name.get(t, "?")
                try:
                    results_by_name[nm] = t.result()
                except Exception as exc:
                    results_by_name[nm] = exc
        if wait_liveness:
            token = _BACKGROUND.set(True)        # the monitor's pass is background work too
            try:
                return await _finish(domain, sets, results_by_name, limit)
            finally:
                _BACKGROUND.reset(token)
                await client.aclose()
        result = _assemble(domain, set().union(*sets.values()), results_by_name,
                           [task_to_name[t] for t in pending], limit, liveness_pending=True)
        asyncio.ensure_future(
            _enrich_in_background(domain, sets, results_by_name, task_to_name, pending, limit, client, started))
        return result

    snapshot = _assemble(domain, set().union(*sets.values()), results_by_name,
                         [task_to_name[t] for t in pending], limit, liveness_pending=True)
    asyncio.ensure_future(
        _enrich_in_background(domain, sets, results_by_name, task_to_name, pending, limit, client, started))
    return snapshot
