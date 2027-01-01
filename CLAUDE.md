# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

Read-only web dashboard for monitoring FortiGate firewalls via FortiManager. All integrations are strictly read-only — nothing in this project pushes configuration to Fortinet devices.

## Running the Flask web app

```bash
# Install dependencies
uv sync

# Development
python wsgi.py            # https://localhost:5443

# Production (gthread worker required for background summary job)
gunicorn --workers 2 --threads 4 --worker-class gthread --bind 0.0.0.0:5443 wsgi:app
```

The app auto-enables HTTPS if `certs/cert.pem` and `certs/key.pem` exist (self-signed is fine; generate with `openssl req -x509 ...`). Both cert files are gitignored.

Configuration is read from `.env` (gitignored). Key variables:

```
SECRET_KEY=              # Flask session signing key
FMG_PRIMARY_HOST=<your-fortimanager-ip>   # Used for ADOM/device/policy queries
FMG_API_TOKEN=your-bearer-token-here   # preferred
# FMG_USERNAME=your-api-username         # fallback if no token
# FMG_PASSWORD=your-api-password
FMG_VERIFY_SSL=false
CPU_WARN=70  CPU_CRIT=90
MEM_WARN=75  MEM_CRIT=90
RULE_LOOKUP_CACHE_INTERVAL_MIN=60  # Rule Lookup cache refresh interval
SUMMARY_REFRESH_HOUR=1   # nightly summary recalculation hour (default 01:00)
SUMMARY_REFRESH_MINUTE=0
SNMP_ENABLED=false       # enable SNMPv3 polling for FortiManager/FortiAnalyzer/FortiAuthenticator CPU/mem
SNMP_PORT=161
SNMP_TIMEOUT=5
SNMP_RETRIES=1
SNMP_POLL_INTERVAL=60    # seconds between background poll cycles
SNMP_USER=
SNMP_AUTH_PROTOCOL=SHA   # SHA | SHA256 | SHA512
SNMP_AUTH_KEY=
SNMP_PRIV_PROTOCOL=AES   # AES | AES192 | AES256
SNMP_PRIV_KEY=
```

Infrastructure dashboard targets (FortiManager, FortiAnalyzer, FortiCollector, FortiAuthenticator, etc.)
are defined in `infra_targets.json` (gitignored). Copy `infra_targets.example.json` to get started.
Each entry is `{ "label": "...", "host": "...", "type": "..." }`. Add or remove entries freely.
An optional `"token"` field on any entry sets a per-device bearer token (each Fortinet appliance
type generates its own token). Token priority: per-device `"token"` → `FMG_API_TOKEN` → username/password.

CPU/memory for `FortiManager`, `FortiAnalyzer`, and `FortiAuthenticator` entries is sourced via
SNMPv3 polling (see `app/infra_health_cache.py`), not FMG JSON-RPC — FortiAuthenticator in
particular has no JSON-RPC status/resource API. A background poller
(`app/infra_health_cache.py`, `SNMP_POLL_INTERVAL` seconds, default 60) queries each target and
caches `{cpu, mem, snmp_status}`; `/api/infrastructure` reads instantly from this cache. Optional
per-device `"snmp_user"` / `"snmp_auth_key"` / `"snmp_priv_key"` / `"snmp_auth_protocol"` /
`"snmp_priv_protocol"` fields override the global `SNMP_*` `.env` defaults, following the same
override-over-default pattern as `"token"`. `FortiCollector` entries (and any other type) continue
to use the legacy FMG JSON-RPC CPU/mem path unchanged.

CPU/mem OIDs live in `OID_MAP` in `app/infra_health_cache.py`. FortiManager's OIDs are confirmed
against a real FMG-VM64-KVM (v7.6.7), cross-checked against the FMG GUI's System Resources widget
— CPU is a direct percentage OID (`fmSystem` group, `1.3.6.1.4.1.12356.103.2.1.1.0`), but memory
has no native percentage OID and is derived from used-KB/total-KB. FortiAnalyzer and
FortiAuthenticator OIDs are still NOT confirmed against real hardware — verify both with
`snmpwalk` or Fortinet's official MIBs before enabling `SNMP_ENABLED=true` for those types in any
production environment.

SNMPv3 privacy (AES) requires the `cryptography` package — without it, `pysnmp` fails silently
with `Ciphering services not available` on every request needing `authPriv`.

## Demo mode

`DEMO_MODE=true python wsgi.py` runs on the in-process synthetic FortiManager
(`app/demo_fmg.py`, a read-only `SyntheticFMG`) with seeds from `app/demo_data/`
(sign in as `demo-admin` or `demo-viewer`, password `gatecrest-demo`). Guard rails live
in `app/demo.py` and are pinned by `tests/test_demo_mode.py`: demo mode must never reach a
real FortiManager, never send mail, files or AI requests out, and never write
configuration. A new outbound client calls `demo.refuse_outbound()`; a new JSON/SQLite
store goes in `_RUNTIME` (runtime writes land in git-ignored `.demo-data/`); a new admin
write route outside `_BLOCKED_PREFIXES` gets added there. See `docs/demo-mode.md`.

## User management

```bash
python manage_users.py add <username> [--password <pw>] [--role admin|viewer]
python manage_users.py list
python manage_users.py delete <username>
python manage_users.py secret   # generate a SECRET_KEY value
```

User accounts are stored in `users.json` (committed). Passwords are bcrypt-hashed.

## Flask app architecture

```
app/
  __init__.py          # Flask app factory, registers blueprints, starts background schedulers
  config.py            # Reads .env into a Config object
  auth.py              # Session-based login; bcrypt password verify against users.json
  fmg_client.py        # FortiManager JSON-RPC client (context manager: auto login/logout)
  hygiene.py           # Rule hygiene check engine (10 checks: unnamed, unlogged, shadow, disabled, expired, unhit, missing security profile, redundant, over-permissive, broken references)
  hygiene_ai.py        # AI Explain for a single Rule Hygiene finding — narrates one already-computed finding, never re-runs a check
  device_review.py     # Audit Review check engine — interface protocol checks; add new checks here
  rule_review.py       # Policy analysis + route-tracing engine; zone policy integration
  zone_db.py           # Zone policy DB engine — loads policy_db.json, runs queries, validates, handles CRUD
  summary_job.py       # Background job: managed firewall + rule counts; nightly APScheduler
  adom_cache.py        # Background cache: ADOM list from FortiManager, refreshed every 30 min
  ai_usage.py           # AI Assist usage/cost tracking, SQLite-backed (ai_usage.db)
  host_metrics.py       # Host CPU/mem/disk sampling, SQLite-backed (host_metrics.db); Admin page graphs
  groups.py            # Group management: tab permissions + ADOM access control (groups.json)
  decorators.py        # login_required, tab_required, admin_required, check_adom_access
  app_settings.py      # Persistent app settings (app_settings.json); used for external_api_enabled toggle
  api_tokens.py        # Bearer token CRUD for the external API; SHA-256 hashes stored in api_tokens.json
  package_change_alerts.py  # Package Change Alerts: rules, policy-diff filter, dedupe, email; invoked by config_diff_scheduler
  ai_narrate.py        # Shared best-effort LLM narration helper (ai_enabled(), safe_narrate()); the AI only explains computed results
  network_lookup.py    # Network Lookup classification engine (pure: interface/route data vs one network)
  network_lookup_data.py  # Network Lookup data: collect_live (FMG) / collect_cached (route_store + snapshots), prefilter
  route_store.py       # Per-device IPv4 routing tables in the shared collector DB (Network Lookup cache)
  route_cache.py       # Collector job: refreshes routing tables every NETWORK_ROUTES_REFRESH_MINUTES
  rule_lookup_ai.py    # Rule Lookup AI: Explain results + natural-language to Source/Destination/Port fields (re-validated by the search parsers)
  zone_ai.py           # Zone Policy AI: Explain query results, Segmentation Health summary (server recomputes the data)
  executive_briefing.py            # Executive Briefing: allow-listed KPIs, week-over-week deltas, freshness, email HTML
  executive_briefing_scheduler.py  # Weekly Executive Briefing job + config (executive_briefing.json)
  license_renewal_ai.py  # License renewal plan: deterministic per-ADOM grouping/tags + optional AI narration
  routes/
    auth_routes.py            # /login, /logout
    dashboard_routes.py       # /, /firewalls, /versions (Jinja2 pages)
    api_routes.py             # /api/* JSON endpoints consumed by frontend JS
    hygiene_routes.py         # /hygiene page + /api/hygiene/* endpoints
    rule_review_routes.py     # /rule-review page + /api/rule-review/* endpoints
    zone_routes.py            # /zone-policy page + /api/zone/* endpoints
    audit_review_routes.py    # /audit-review page + /api/audit-review/* endpoints
    admin_routes.py           # /admin page + /admin/api/* group/user/log/ADOM/settings/token endpoints
    pending_changes_routes.py # /pending-changes page + /api/pending-changes/* endpoints
    external_api_routes.py    # /external/api/* bearer-token endpoints for FW-Analyst integration
wsgi.py                # Entry point; SSL context wiring
policy_db.json         # Network segmentation policy database (gitignored — runtime data)
groups.json            # Group definitions (gitignored — copy from groups.example.json); includes tab and ADOM permissions
app_settings.json      # App feature flags (gitignored — copy from app_settings.example.json)
api_tokens.json        # Hashed bearer tokens (gitignored — copy from api_tokens.example.json)
package_change_alerts.json  # Package Change Alert rules + dedupe state (gitignored — copy from package_change_alerts.example.json)
```

### ADOM filtering convention

All ADOM list endpoints filter out names that start with `"forti"` (case-insensitive) — these are FortiManager system ADOMs (FortiManager_Managed_Devices, etc.) that don't contain real firewall policy packages. Both `/api/adoms` and `/api/rule-review/adoms` apply this filter. Any new ADOM-returning endpoint should do the same.

### ADOM access control

Groups have two layers of access control:

1. **Tab access** — which navigation tabs a non-admin user can see (existing).
2. **ADOM access** — which FortiManager ADOMs a non-admin user can interact with (added).

Each group in `groups.json` may include:
```json
{
  "adom_restrict": true,
  "allowed_adoms": ["Enterprise Services", "Enterprise Dev", "Enterprise SDWAN"]
}
```

**Access rules:**
- Admin users → always unrestricted (all ADOMs, all tabs).
- Non-admin users with at least one group where `adom_restrict=false` → unrestricted ADOM access.
- Non-admin users where every group has `adom_restrict=true` → union of their `allowed_adoms` lists.
- User in no group → no ADOM access.

**Enforcement** (`app/decorators.py → check_adom_access(adom)`): called at the top of every ADOM-scoped API route. Returns a 403 JSON response if the user cannot access the ADOM. ADOM list endpoints (`/api/adoms`, `/api/rule-review/adoms`) silently filter out inaccessible ADOMs.

**ADOM cache** (`app/adom_cache.py`): queries FortiManager at startup and every 30 minutes. The admin UI uses this list to populate the ADOM checkbox picker in the group editor. New ADOMs are discovered automatically but are **never automatically added** to any group's `allowed_adoms` list — restricted groups must be explicitly updated by an admin.

**Admin API endpoint** `GET /admin/api/adoms` returns `{ adoms: [...], last_updated, status }` from the cache.

### FortiManager client design

`FMGClient` in `app/fmg_client.py` authenticates to FortiManager's JSON-RPC API (`/jsonrpc`) and queries managed FortiGate devices through FortiManager's proxy endpoint (`/sys/proxy/json`). This means the app never connects directly to individual firewalls — all firewall data flows through FortiManager.

**Version, swallowed failures, proxy errors.** `client.version` (an `FMGVersion`, lazily read from `/sys/status`, `None` if unavailable) lets code branch on the FMG release — `client.version >= (7, 6)`; it orders on major.minor.patch only. Several methods deliberately swallow failures and return `{}`/`[]`; each such failure is now also recorded in `client.degraded[op] = {url, code, message}` (via `_note_degraded`), so "no data" can be told apart from "FMG refused" (`FMGError.code` is FMG's status code; `-11` = no permission for the API token's admin profile). Only `get_performance`, `get_resource_usage` and `get_audit_log` record so far — add `_note_degraded` to other swallow sites as they are touched. `_proxy()` treats a per-device wrapper that has a non-zero `status` and no `response` (e.g. `No tunnel 80` when the FGFM tunnel is down) as an error: `http_status` 502, empty `payload`, plus a `proxy_error` key — it is never returned as device data.

**Recorded FMG fixtures.** `app/fmg_recorder.py` captures and replays FMG JSON-RPC traffic so FMG-version breakage shows up in CI. Set `FMG_RECORD_FILE=<path>` (or run `scripts/record_fmg_fixture.py`, which also swaps real ADOM/device names for neutral ones) and every `FMGClient._post` exchange is scrubbed (secrets, IPv4s, serials, e-mails, supplied literals) and saved; tests plug `ReplayTransport(path).post` into a client (`c._post = ...`) and run the real methods and the API self-test offline. Fixtures live in `tests/fixtures/fmg_<version>/exchanges.json`; `tests/test_fmg_replay_fixtures.py` runs every one (add the new directory's expectations to `EXPECTED`). The repo is public: scrubbing is best-effort, so read a capture before committing it. Identical requests replay in recorded order (task polling); URLs whose params change per run (audit-log time window) go in `loose_urls`.

**Device firmware strings** (`v7.6.8`, `v8.0.2`) come from `app.fmg_helpers.format_fortios_version(device, prefix="v", unknown="n/a")` — the single implementation behind the Versions, Map, Config-Delta, Audit Review, license-sweep and executive-summary views, and Device Review's firmware check (`prefix=""`). It handles FMG's legacy `os_ver` encoding (`700` → 7), string `os_ver` like `"7.0"` (leading integer only), and drops an unknown patch (`-1`/missing) instead of rendering `v7.6.-1`. Don't re-inline this; `app/psirt/engine.py` keeps its own copy only because that package is vendored.

Health status uses a three-tier model: green (healthy), yellow (warn threshold crossed), red (crit threshold crossed or unreachable). Thresholds are the `CPU_WARN/CRIT` and `MEM_WARN/CRIT` env vars.

Sessions expire after 1 hour. `COOKIE_SECURE` is automatically set when SSL is active.

### Background summary job

`app/summary_job.py` runs a background thread at startup and on a nightly schedule (APScheduler). It enumerates all ADOMs, counts managed devices and policy rules (only in ADOMs that have devices — empty system ADOMs are skipped). Each device is also bucketed by its dvmdb `ha_mode` (1/2 = HA cluster, anything else = standalone) into `ha_clusters`/`standalones`, shown under the Managed Firewalls count on the dashboard (the "members" figure is `clusters × 2`, an approximation). Results live in an in-memory dict; `/api/summary` reads from it instantly.

**Critical production requirement:** Gunicorn must use `--worker-class gthread`. The default `sync` worker forks child processes — background threads from the parent do not transfer, so the scheduler would never fire. Use `--workers 2 --threads 4 --worker-class gthread`.

### Rule Review tab

`GET /hygiene` → `hygiene.html` + `hygiene.js`

Six sections, each with its own ADOM selector, working independently (tab displays as "Rule Review" in the nav; internal key remains `rule_hygiene`):
1. **Policy Rules** — select ADOM + package, rule table loads automatically. Features:
   - Full-text regex search across name, ID, comment, source, destination, service, interfaces
   - Field-scoped filter dropdown (search within a single column)
   - Address groups and service groups expand inline (click the triangle) to show member objects; group member lists over 10 entries paginate (10/25/50/100 per page)
   - Address objects show subnet detail when available
   - Interface badges (source = blue, destination = green)
   - Page size 10/25/50/100 with `<< < … > >>` pagination
   - Export (CSV/JSON/PDF) — each export includes a filter header block at the top (package, ADOM, timestamp, search terms, total/filtered counts)
2. **Object Lookup** — search address/service objects and groups by name; "Where Used" traces direct and group-indirect policy references.
3. **Interface Lookup** — find which firewall interface(s) in an ADOM are assigned a given IP.
4. **NAT Lookup** — search VIP and IP Pool objects by IP, CIDR (`10.1.0.0/16`), or trailing-wildcard octets (`10.1.*.*`); ranges match any object they overlap.
5. **Rule Lookup** — searches every policy rule of an ADOM by source, destination and port without live FMG calls. Files: `app/rule_lookup.py` (pure matching engine), `app/rule_lookup_cache.py` (cache), `app/static/js/rule_lookup.js` (UI), routes `POST /api/hygiene/adoms/<adom>/rule-lookup` (+ `/refresh`) in `hygiene_routes.py`, tab key `rule_hygiene`.
   - **Cache:** in-memory per process. Unlike upstream (`web/4thealth`) there is deliberately NO scheduler wired into `start_all_schedulers()` — the collector's memory is invisible to web workers. The first search for an ADOM returns 202 "warming" and builds it in the background; later searches rebuild lazily once an entry is older than `RULE_LOOKUP_CACHE_INTERVAL_MIN` (default 60), serving stale data meanwhile. A failed refresh keeps previous data (`status: error`); failed packages are listed in `package_errors`. Policy-block rules are expanded.
   - **Inputs:** source/destination accept IP, CIDR, dotted netmask, trailing-octet wildcard (`10.1.*.*`) or an address/group name pattern (`grp-App*`); port accepts `tcp/443`, a bare port (tcp or udp), a range, or a service name.
   - **Labels per field:** `exact`, `broader`, `narrower`, `overlap`, `name`. A rule is listed if source or destination matches; port-only matches are counted and shown on request (`include_port_only`).
   - **Not matched:** `all`/`any` or negated (`srcaddr-negate`/`dstaddr-negate`) fields — counted in `skipped_count`. FQDN/geography objects match by name only.
   - **AI Explain:** `GET /api/hygiene/rule-lookup/ai-status` and `POST /api/hygiene/adoms/<adom>/rule-lookup/explain` (`app/rule_lookup_ai.py`, feature tag `rule_lookup_explain`; gated on `ai_assist_enabled`). The client posts back the rows it already holds (first 25 used, `rows_not_shown` passed to the model); no re-search, no cache access. Button hidden unless status is available.
   - **Natural-language input:** `POST /api/hygiene/rule-lookup/parse` body `{text}` -> `{src,dst,port}` (`app/rule_lookup_ai.parse_nl_query`, feature tag `rule_lookup_nl_parse`; 503 when AI off, 400 invalid/oversized/all-empty, 502 provider failure). Only src/dst/port are read from the model, each post-validated with `_parse_addr_search` / `parse_port_query`; a bare service-name port is not validated (needs ADOM data; the search reports unknown names). Never runs the search or touches the cache; the UI fills + highlights the inputs and the user presses Search. Box hidden unless `ai-status` is available.
6. **Network Lookup** — "is this network on a firewall, or just somewhere in the environment?" for one exact IPv4 network (`x.x.x.x/x`) in an ADOM. Files: `app/network_lookup.py` (pure classification), `app/network_lookup_data.py` (per-firewall data, live or cached), `FMGClient.get_device_interfaces_strict()` / `get_device_routes_strict()` (raise on failure and tag each entry with its VDOM; the older `*_all_vdoms` helpers swallow errors and are unchanged), `app/static/js/network_lookup.js` (UI, element IDs prefixed `nw`), route `POST /api/hygiene/adoms/<adom>/network/lookup` in `hygiene_routes.py`, tab key `rule_hygiene`. Ported from `web/4thealth` (upstream `e5ab8b9`..`7542cd5`); the cache layer is 4thealth-plus only.
   - **Ranking per firewall/VDOM:** *Directly attached (owner)* = an interface subnet (primary or secondary IP) equals the network (connected routes merge into it) > *Has route (transit/remote)* = exact non-connected route > *Broader route* (longest only) > *More specific inside*. A route only proves reachability, so output never says "behind"; only an interface subnet marks the owner.
   - **Never rows:** the default route (counted in `default_route_only_count`), null/blackhole routes, unnumbered interfaces. `/32` entries inside a larger query are excluded and counted. Caps: `MAX_PER_DEVICE = 5`, `MAX_MORE_SPECIFIC_TOTAL = 200` (exact and broader rows are never capped; hidden counts are reported).
   - **Unknown devices:** a firewall FMG reports offline (`conn_status` present and != 1) is not queried; one whose data is missing or whose queries fail is unknown (or partial if only one of interfaces/routes is missing). They are listed and counted in "checked N of M" — never reported as "no match". Input is normalised (`10.1.2.5/24` → `10.1.2.0/24` with a warning); `/0` and IPv6 are rejected. HA clusters are queried once via the cluster name and tagged in the output.
   - **Cache (flag `NETWORK_LOOKUP_CACHE` + `AUDIT_SNAPSHOTS`, both required; otherwise the lookup is fully live as upstream):** a search reads interfaces from the device snapshots (`snapshot_store`, key `interfaces`, usable up to `snapshot_store.max_age_seconds()`) and routing tables from `route_store` (table `device_routes`, usable up to `NETWORK_ROUTES_MAX_AGE_MINUTES`, default 90) with **no per-firewall FMG call**. Routes get their own collector job (`app/route_cache.py`, every `NETWORK_ROUTES_REFRESH_MINUTES`, default 30, `NETWORK_ROUTES_WORKERS` workers) because the snapshot batch only covers the fleet about weekly and routing tables change in seconds; keeping them in `snapshot_store` would also skew its per-device capture scheduling. The lookup reads the stores directly, **not** `audit_data`, whose stale-key fallback is a live read that swallows errors (an FMG failure would look like an empty config → false "no match"); missing/stale/unreadable data is reported unknown/partial. A failed route refresh keeps the previous table and records the error; a table over `NETWORK_ROUTES_MAX_ROUTES` (default 50000) is stored cut off with `truncated` and the report warns for that firewall.
   - **Request/response:** body `{network, live?}`; only a boolean `true` forces live (never writes the stores). The response is upstream's report plus `source` (`cache`|`live`), `data_as_of` (oldest `collected_at` used) and `device_data_as_of`. The UI shows "Cached data — collected N min ago" / "Live" and a **Re-check live** button that repeats the last searched network with `live: true`.
   - **Speed:** the collector stores each route's parsed prefix (`_n`, `_l`, from `route_store.trim_route`) and `network_lookup_data.relevant_routes()` drops routes that cannot affect the answer (everything except default routes and routes that equal/contain/lie inside the query) before the engine runs; a test pins the filtered report to the unfiltered one. Synthetic 1,000 firewalls x 500 routes: ~0.95 s per cached lookup (3.3 s before the filter). `scripts/verify_network_routes_load.py` sizes the store and times the lookup (run it on the production host before enabling); `scripts/probe_network_lookup_data.py` is the read-only lab-FMG probe for route data.
   - **Confirmed / not yet confirmed against real hardware:** the lab FortiWiFi-71G (FMG 7.6) reports connected routes as type `connect` and others as `static`, so `CONNECTED_ROUTE_TYPES` is right. The blackhole markers (`BLACKHOLE_INTERFACES`, `BLACKHOLE_ROUTE_TYPES`) are still unobserved (the lab device has no null route) — add one and run `scripts/probe_network_lookup_data.py` to confirm.
   - **Wording rules:** a more-specific interface subnet is shown once (the interface; its connected route is dropped). A search whose only matches are inside the query says "no firewall has this exact network … but N firewall(s) have more specific networks inside it".

Backend: `POST /api/hygiene/policies` returns `srcaddr_exp`, `dstaddr_exp`, `service_exp` arrays with `{name, type, members?, detail?}` objects alongside the flat name lists. Also returns `srcintf`/`dstintf`. Gated to both `rule_hygiene` and `audit_review` tabs — the latter because Audit Review's own Log-Based Rule Review section (see below) also resolves package rules through this endpoint.

The **Hygiene Analysis** section that used to live at the bottom of this page (rule checks, Find Unused Objects, AI Explain) now lives on the **Audit Review** tab — see below. The `/api/hygiene/*` endpoints it uses are unchanged; only the tab gating and UI location moved.

**Exempt whitelist:** any rule whose comment field contains "exempt"
(case-insensitive substring, `app/hygiene.py::_is_exempt()`) is filtered out
of every check's findings in `run_checks()` — applies to both interactive
and Scheduled Rule Hygiene runs. Filtering happens on the *output* findings,
not the input policy list, so shadow/redundant analysis for other rules
stays correct (an exempted rule still counts as the earlier/broader rule
when determining whether it shadows something else). Hygiene Fix's
over-permissive "Exempt (keep enabled)" option (see Rule Validation tab
below) writes a `[HygieneFix EXEMPT YYYY-MM-DD]` comment tag, which this
same substring match then recognizes — closing the loop between the two
features.

### Audit Review tab

`GET /audit-review` → `audit_review.html` + `audit_review.js`

Multi-section layout with unified tab access (internal key: `audit_review`; the page merges what used to be the separate Device Review tab with the Rule Review tab's Hygiene Analysis section):

1. **Device Review** (top) — runs configurable security checks against every device in a selected ADOM. Combines interface-protocol analysis with CIS hardening checks in a single unified results table.
2. **Hygiene Analysis** (middle) — select ADOM + package, run 10 checks, filter/export findings (CSV/JSON/PDF).
3. **Log-Based Rule Review** — see below.
4. **PSIRT Advisory Assessment** (bottom) — see below.

**Device Review workflow:**
1. Select ADOM → device list loads automatically.
2. Choose which checks to run (all checked by default).
3. For parameterised CIS checks, a **Check Parameters** panel appears — enter expected IPs before running.
4. Click **Run Analysis** — a per-device progress loop fires, findings appear in a filterable, paginated table.
5. Export results as CSV, JSON, or PDF.

**Result values:**
- `INSECURE` — red: cleartext protocols (HTTP, Telnet) are enabled
- `FAIL` — red: CIS check failed (server missing, sync disabled, etc.)
- `WARN` — yellow: CIS host check — service is active but configured servers do not match expected (NTP, Syslog, FortiAnalyzer, DNS); effectively unreachable for Interface Protocols (unknown protocols default to informational)
- `CONFIG_MISSING` — yellow: CIS check ran but no expected values were supplied; device value shown for information
- `PASS` — green: CIS check passed
- `INFO` — blue: informational finding (e.g. PING enabled; interfaces with only informational protocols)

**Protocol severity configuration:** Create `protocol_severity.json` at the project root (gitignored) to override default protocol classifications. See `protocol_severity.example.json` for all defaults and valid values (`secure`, `insecure`, `info`, `null`). Overrides take effect on app restart.

**Implemented checks (26 total):**

| Key | Name | CIS Level | data_keys | Parameterised |
|-----|------|-----------|-----------|---------------|
| `interface_protocols` | Interface Protocols | — | `interfaces` | No |
| `ntp_config` | NTP Configuration | L1 | `ntp` | Yes (expected IPs) |
| `syslog_config` | Syslog Configuration | L1 | `syslog` | Yes (expected IPs) |
| `trusted_hosts` | Trusted Hosts on Admin Accounts | L1 | `admins` | No |
| `default_admin` | Default 'admin' Account | L1 | `admins` | No |
| `admin_mfa` | Admin Two-Factor Authentication | L1 | `admins` | No |
| `idle_timeout` | Admin Idle Timeout | L1 | `system_global` | Yes (max minutes) |
| `lockout_threshold` | Admin Lockout Threshold | L1 | `system_global` | Yes (max attempts) |
| `password_length` | Password Minimum Length | L1 | `password_policy` | Yes (min chars) |
| `log_disk` | Local Disk Logging | L1 | `log_disk` | No |
| `log_severity` | Log Severity Level | L1 | `log_disk` | Yes (max severity) |
| `log_faz` | FortiAnalyzer Logging | L1 | `log_faz` | Yes (expected FAZ IP) |
| `dns_servers` | DNS Servers | L1 | `dns` | Yes (expected IPs) |
| `snmp_version` | SNMP Version Enforcement | L1 | `snmp_community`, `snmp_sysinfo` | No |
| `snmp_readonly` | SNMP Read-Only | L2 | `snmp_users` | No |
| `tls_version` | Minimum TLS Version | L1 | `system_global` | Yes (min TLS) |
| `ssh_ciphers` | SSH Strong Ciphers | L2 | `system_global` | No |
| `firmware_version` | Firmware Version Compliance | L1 | `device_meta` | Yes (min version) |
| `ha_sync` | HA Sync Status | L2 | `ha_status` | No |
| `hostname_changed` | Hostname Changed From Default | L1 | `system_global` | No |
| `admin_port_nondefault` | Non-Default Admin Port | L1 | `system_global` | No |
| `prelogin_banner` | Pre-Login Banner Enabled | L1 | `system_global` | No |
| `timezone_set` | Timezone Explicitly Configured | L1 | `system_global` | No |
| `vpn_weak_crypto` | VPN Weak Crypto (Phase1/Phase2) | L2 | `ipsec_phase1`, `ipsec_phase2` | No |
| `vpn_pfs` | VPN Perfect Forward Secrecy | L2 | `ipsec_phase2` | No |
| `vpn_ike_version` | VPN IKE Version | L2 | `ipsec_phase1` | No |

Note: `system_global` is fetched once and shared by `idle_timeout`, `lockout_threshold`, `tls_version`, `ssh_ciphers`, `hostname_changed`, `admin_port_nondefault`, `prelogin_banner`, and `timezone_set`. `admins` is shared by `trusted_hosts`, `default_admin`, and `admin_mfa`. `log_disk` is shared by `log_disk` and `log_severity`. `device_meta` is populated from the device list (no extra API call). `ipsec_phase1`/`ipsec_phase2` fetch `vpn.ipsec/phase1-interface` and `vpn.ipsec/phase2-interface` from all VDOMs via FMG proxy (`FMGClient.get_device_ipsec_phase1`/`get_device_ipsec_phase2`); `ipsec_phase1` is shared by `vpn_weak_crypto` and `vpn_ike_version`, `ipsec_phase2` by `vpn_weak_crypto` and `vpn_pfs`.

**Check engine — `app/device_review.py`:**

The check registry (`CHECKS` list) is the single place to add new checks. Each entry is:

```python
{
    "key":          "my_check",           # unique ID used in API + JS
    "name":         "Display Name",       # shown in UI checkbox list
    "description":  "One-line summary",   # tooltip
    "data_keys":    ["interfaces"],       # which device data blobs to fetch
                                          # see implemented data_keys above
    "params_schema": [],                  # [] = binary check, no user input
                                          # or list of input descriptors:
                                          # [{"key","label","type","placeholder","required"}]
    "run":          _my_check_function,   # callable(device_name, device_data, params) -> list[Row]
}
```

`device_data` is a dict populated by the route from the `data_keys` list — only the keys needed by selected checks are fetched per device. `params` is the user-supplied values for that check (empty dict for binary checks).

A `Row` dict must contain: `device`, `interface` (or `"system"` for device-level checks), `vdom`, `ip`, `type` (or `"system"`), `status`, `check`, `result`, `detail`, `protocols`, `has_insecure`, `has_secure`.

`CHECKS_META` (serialisable — no `run` key) is passed to both the page template and the frontend as `CHECK_DEFS`, driving the params panel UI dynamically.

**API endpoints:**
- `GET  /api/audit-review/adoms/<adom>/devices` — list devices in an ADOM
- `POST /api/audit-review/run/device` — body: `{ adom, device, checks, check_params }` — single device (used by progress loop)
- `POST /api/audit-review/run` — body: `{ adom, devices, checks, check_params }` — bulk run; `devices: []` means all, `checks` absent means all, `check_params` maps check key → param dict
- `GET  /api/audit-review/ai-summary-status` — reports whether AI Summary is available (reads the `ai_assist_enabled` app-settings flag)
- `POST /api/audit-review/ai-summary` — body: `{ adom, results, checks }` — narrates an already-computed run; returns `{ narrative, narrative_error }`, never a 500

AI Summary ("Summarize with AI" on the Device Review results table) reuses
the same `ai_assist_enabled` app-settings flag as Rule Validation's AI
Assist (Admin → AI Assist) — there is no separate Audit Review toggle.

**Adding a new CIS check (binary example):**
1. Add a proxy method to `fmg_client.py` if new device data is needed.
2. Add a fetch branch in `_fetch_device_data()` in `audit_review_routes.py` for the new `data_key`.
3. Write `_run_my_check(device_name, device_data, params) -> list[Row]` in `device_review.py`.
4. Append an entry to `CHECKS` with the appropriate `data_keys` and empty `params_schema`.
No template or frontend JS changes are needed for binary checks.

**Hygiene Analysis section** — select ADOM + package, run 10 checks, filter/export findings (CSV/JSON/PDF). Uses the same `/api/hygiene/*` endpoints as the Rule Review tab's Policy Rules section (package listing is shared; `run` and `unused-objects` are gated to `audit_review` only, since this is the section's new home). The `broken_refs` check flags rules referencing the FortiOS `"none"` deleted-object sentinel or empty address/service groups — it re-fetches `addr_groups`/`svc_groups` (the same call `shadow`/`redundant` already make) only when selected.
- **Find Unused Objects** button (next to Run Analysis) scans the selected package and lists address/address-group/service/service-group objects not referenced by any policy rule (BFS group-member expansion catches indirect references; FortiGuard/built-in objects like `all`/`ANY`/`g-*`/`ISDB-*` are excluded). A scope selector (All / Local only / Global only) controls whether the shared Global-ADOM object pool is included — services and service groups have no global pool, so `scope=global` always returns empty for those. Results are filterable/paginated (10/25/50/100) with CSV/JSON export. Backend: `GET /api/hygiene/unused-objects?adom=&pkg=&scope=`, logic in `app/hygiene.py::find_unused_objects()`.

**AI Explain endpoints:**
- `GET  /api/hygiene/ai-explain-status` — reports whether AI Explain is available (reads the `ai_assist_enabled` app-settings flag)
- `POST /api/hygiene/explain-finding` — body is a single finding object; narrates it via `app/hygiene_ai.py`; returns `{narrative, narrative_error}`, never a 500

AI Explain ("Explain" button on individual Hygiene Analysis findings) reuses
the same `ai_assist_enabled` app-settings flag as Rule Validation's AI
Assist and Audit Review's own AI Summary (Admin → AI Assist) — there is no
separate toggle for it.

#### Log-Based Rule Review

New section on `/audit-review` (below Hygiene Analysis, above PSIRT
Advisory Assessment), single-rule scope: select ADOM + Policy Package +
one rule + a day range (1-60), and see which of that rule's configured
single-host address members and single-port service objects (including
members reached through address/service group expansion) actually
appeared in FortiAnalyzer traffic logs over that window. Subnets, IP
ranges, FQDN objects, `all`/`any`, and multi-port services are shown as
informational "not evaluated" entries — never flagged, since log IPs
can't meaningfully prove a subnet or range is unused.

Depends on a separate app, **4tlog** (`~/code/github/web/4tlog`), which
owns the FortiAnalyzer connection this feature needs. 4tlog exposes a
bearer-token-authenticated `POST /external/api/log-usage` endpoint
(same auth pattern as this app's own `/external/api/`) that runs a
`policyid`-scoped FAZ log search across the rule's package's device
scope and returns only the aggregated distinct source IPs, destination
IPs, and destination ports observed — never raw log rows. See
`docs/superpowers/specs/2026-09-23-log-usage-endpoint-design.md` for
that endpoint's contract (implemented in 4tlog's own repo, not here).

**Feature gate:** Admin → Log Hygiene — 4tlog base URL, bearer token,
and an `enabled` toggle, stored in `log_source_config.json` (gitignored;
copy `log_source_config.example.json`). Unlike `api_tokens.json` (which
hashes *inbound* tokens this app verifies), this token is stored
reversibly since this app sends it on every outbound call — same
convention as `infra_targets.json`'s per-device `"token"` field. A "Test
Connection" button probes 4tlog's existing `/external/api/executive/summary`
endpoint as a lightweight reachability/auth check.

**Check engine:** `app/log_hygiene.py::check_rule_log_usage(adom, pkg,
policy_id, days)` — fetches the rule from FMG, expands its
srcaddr/dstaddr/service fields via `app.hygiene._expand_group_members`
(BFS group expansion, same helper the Hygiene Analysis shadow/redundant/
unused-objects checks already use), classifies each resolved leaf as an
evaluable single host (`/32` address object) or single discrete TCP/UDP
port vs. an informational "not evaluated" object, resolves the
package's device scope via the existing `FMGClient.get_pkg_scope_members()`,
calls `app.log_usage_client.get_rule_log_usage()`, and diffs configured
members against the observed sets. The result also carries `observed`
(`sources`, `destinations`, `ports`: the sorted distinct values 4tlog returned),
shown as the "Observed in Logs" section so a rule of subnets/`all`/`ALL` still
shows what actually hit it. `days` is always clamped server-side
to [1, 60]. Raises `LogHygieneError` for a stale/renamed rule id or a
package with no device scope; `app.log_usage_client.LogUsageError` for
any 4tlog-side failure (not configured, unreachable, unauthorized) — both
degrade to a clear JSON error, never a 500.

**API endpoints:**
- `GET  /api/audit-review/log-usage-status` — `{ available: bool }`,
  same contract shape as `ai-summary-status`
- `POST /api/audit-review/log-usage-check` — body
  `{ adom, pkg, policy_id, days }`, returns the diff result or a
  400/502/503 error object

#### PSIRT Advisory Assessment

New section on the same `/audit-review` page (below the Hygiene Analysis
section), not a separate nav tab. Paste or upload (`.eml`/`.txt`) a Fortinet PSIRT
advisory email; an LLM extracts structured fields (advisory ID, CVE IDs,
affected version ranges, workaround text, severity, exploitation wording)
into an editable review form — the only LLM touchpoint in this feature.
Everything downstream is deterministic: `app/psirt/engine.py::assess()`
scans the selected ADOM (or every ADOM the user can access, via `"*"`)
for affected firmware and whether any documented workaround is already
applied, then `app/psirt/scoring.py` computes priority from CVSS band,
Fortinet's exploitation wording, and CISA KEV catalog membership. Ported
from `~/code/github/ai/4tanalyst`'s `psirt/` package — see
`app/psirt/VENDORED_FROM.md` for provenance and the sync workflow.

**Workaround checks** (`app/psirt/workaround_checks.py`) — a registry
matching recognized workaround phrasing to real FortiManager config
checks via `app/fmg_client.py`: disabling HTTP/HTTPS admin access,
disabling GUI on internet-facing interfaces, and trusted-hosts
restriction (the last one reuses the same logic as Device Review's
`trusted_hosts` CIS check). Unrecognized workaround text always yields
`manual_verification_required` — never guessed.

**Enrichment** — best-effort fetches against the fortiguard.com advisory
page and the CISA KEV feed, gated by `PSIRT_ENRICHMENT_ENABLED` (default
`true`; set `false` for air-gapped deployments). Failures degrade
gracefully — the assessment proceeds on email-derived data alone.

**Feature gate:** reuses the same `ai_assist_enabled` app-settings flag as
every other AI-Assist feature in this repo (Admin → AI Assist) — no
separate PSIRT toggle.

**API endpoints:**
- `GET  /api/audit-review/psirt/extract-status`
- `POST /api/audit-review/psirt/extract` — body `{ email_text }` or multipart file upload
- `POST /api/audit-review/psirt/assess/device` — body `{ adom, device, advisory }`
- `POST /api/audit-review/psirt/assess` — body `{ adom: "<name>" | "*", advisory }`
- `POST /api/audit-review/psirt/report` — body `{ assessment }`, returns HTML

No persistence — each assessment is a one-off analysis, same as NAT Lookup
and Rule Validation's AI Assist.

### Device Versions tab

`GET /versions` → `versions.html` + `versions.js` (tab key: `versions`)

Two independent sections:

1. **Device Version** (top) — global all-ADOM firmware version bar chart
   (pre-warmed cache, `app/versions_cache.py`) + per-ADOM version bar chart.
   Select an ADOM from the dropdown; click a bar to list devices on that
   version.

   **Hardware Model charts** sit beneath each version chart (global and
   per-ADOM): same bar style, online **physical units** only. HA clusters are
   expanded into individual member entries via `expand_ha_members()` in
   `fmg_helpers.py` (the cluster's logical record is not counted; members come
   from `ha_slave`, Primary/Secondary by `prio`, IP inherited from the cluster
   when a member reports none), so an active/passive pair counts as 2 units.
   Model bucketing via `modelBucket()` in `versions.js`: any model matching
   `VM` lands in one **Virtual** bar; blank/`n/a` is **Unknown**. Global bars
   open an exportable unit list; per-ADOM bars filter the unit list below
   (combinable with the version filter). `versions_cache.py` now also records
   `ip`, `serial`, `platform`, `ha_role` per unit. The per-ADOM chart uses
   `GET /api/adoms/<adom>/units` (`tab_required("versions")`), not the
   Firewalls tab's `/devices` endpoint.
2. **License Status** (below) — SVG donut charts showing Licensed / Expired
   / Unknown device counts for the selected ADOM (or fleet-wide when no
   ADOM is selected), plus a second "Expiring Soon" donut bucketing
   licensed devices with a known expiry into ≤30 / 31–90 / >90 days. Click
   a slice or legend item to expand a paginated, exportable (CSV/JSON/PDF)
   device list (Device, Status, Expires, Firmware, ADOM). A **Refresh**
   button triggers an immediate sweep.
3. **FortiGuard Subscriptions** (below License Status) — a mini-donut card
   per subscription type (Antivirus, IPS, Web Filtering, App Control,
   Anti-Spam, Outbreak Prevention, Firmware Updates, FortiCloud Sandbox,
   AI Malware Detection, Blocklisted Certificates —
   `FORTIGUARD_SUBSCRIPTION_KEYS` in `app/license_status.py`) showing
   Licensed / Expired / No License counts across the same device set as
   the License Status section above. Click a card's slice or legend to
   expand the same paginated/exportable device-list pattern. Shown only
   once at least one device's `all_devices` record carries a non-empty
   `subscriptions` dict — this is the same sweep, not a separate fetch.

**Data source — deliberately reuses `app/license_status_cache.py` rather
than adding a second sweep:** that module already runs a daily,
per-device fleet sweep for the `/external/api/executive/summary` payload
(see External API section above) — the only per-device call FortiOS
exposes for license status, hence the daily (not 15-minute) cadence. Its
`_classify_devices()` now also returns an `all_devices` list (every
device, every status, `{device, adom, status, expires, firmware,
subscriptions}`) rather than only the non-licensed `details` the
executive summary uses; `firmware` is built from the same
`os_ver`/`mr`/`patch` roster fields `app/versions_cache.py` uses.
`subscriptions` (`{key: {status, expires}}`, one entry per
`FORTIGUARD_SUBSCRIPTION_KEYS` member) comes from the same
`app/license_status.py::parse_license_payload()` call already made for
the FortiCare licensed/expired/unknown classification — FortiOS returns
both in one `/api/v2/monitor/license/status` response, so no extra FMG
call. Adding a second, independently-scheduled per-device sweep for this
tab would double the FMG load of the one expensive call this module
exists to amortize — so the tab's **Refresh** button calls the *same*
`license_status_cache.refresh_now()` used fleet-wide, and both consumers
(this tab and the executive summary) always see the same underlying
sweep result.

**API endpoints** (all `@tab_required("versions")`):
- `GET  /api/devices/all/license` — fleet-wide `all_devices`, ADOM-access filtered
- `POST /api/devices/all/license/refresh` — trigger an immediate sweep (non-blocking)
- `GET  /api/adoms/<adom>/license` — `all_devices` filtered to one ADOM (`check_adom_access` enforced)
- `GET  /api/devices/all/license/ai-status` — `{available}` (the `ai_assist_enabled` flag)
- `POST /api/devices/all/license/renewal-plan` — body `{adom?}`; returns `{buckets, narrative, narrative_error}`. See below.

**Renewal plan (AI Assist):** `app/license_renewal_ai.py::build_renewal_buckets(all_devices, as_of)` is deterministic: per-ADOM groups ordered by the soonest of license expiry / hardware EOS, devices tagged `expired|<=30|<=60|<=90|eos_12m`. each `all_devices` record now carries a `platform` string (from the sweep's roster, `""` on older persisted files), matched with `app.model_eos.hw_eos_date`; `eos_12m` is applied only to platforms in the EOS table. `build_renewal_plan()` narrates at most 40 devices (+ counts for the rest; feature tag `license_renewal_plan`). The route always returns the buckets; with AI off it skips the LLM (`narrative` and `narrative_error` both null). Without `adom` it is filtered to accessible ADOMs like `/devices/all/license`; with `adom`, `check_adom_access`. The "Renewal plan" button in License Status is hidden unless the status route says available; output is on-screen only (no export).

**FortiGuard Subscriptions table on the Firewalls tab:** the same
`parse_license_payload()` `subscriptions` dict is also rendered as a table
in the firewall detail modal (`app/static/js/firewalls.js::renderHealthModal()`),
sourced from the live (not cached) `payload("license_status")` call
`_assemble_health()` already makes for the License badge — no relation to
the daily sweep above.

**Multi-VDOM `mgt_vdom` fallback:** `FMGClient.get_device_license_status()`
takes an optional `vdom` argument (appends `?vdom=<vdom>` to the proxy
path). Every path that fetches license status calls it without a VDOM
first (FortiOS's implicit default is root); if that comes back empty, it
retries once against the device roster's own `mgt_vdom` field (skipped
when `mgt_vdom` is missing or already `"root"`) — multi-VDOM devices whose
management VDOM isn't root otherwise show "Unknown" license status even
though the data exists, just not under root. This applies to both the
daily sweep's `_fetch_one()` (`app/license_status_cache.py`) and the live
single-device path — `device_health()` and `device_health_stream()`
(`app/routes/api_routes.py`) both retry the same way before calling
`_assemble_health()`, wrapping the retried payload back into the
`{"payload": ...}` shape `_assemble_health()`'s internal `payload()`
helper expects.

**`expires_soon` treated as licensed:** FortiOS reports a FortiCare/
FortiGuard subscription's status as `"expires_soon"` (not `"licensed"`)
once its contract enters the renewal window — `app/license_status.py`
treats it identically to `"licensed"` (the device/subscription is still
fully licensed; the `expires` date itself, not the status string, is what
communicates urgency — see the Device Versions tab's "Expiring Soon" donut
and the executive-summary `devices_expiring_30/60/90` fields above).
Since a "licensed" status can now mean "renewing soon" per the above, the
Firewalls tab's live detail modal (`firewalls.js::renderHealthModal()`)
colors the License badge and each FortiGuard Subscriptions row by days
until `expires` rather than a flat green: red if `<30` days, amber
(`#ca8a04`) if `<=90`, green otherwise (`<=0` — i.e. no `expires` date —
also green, since an unbounded license has no expiry to warn about). Local
to that live path only — the Device Versions tab's donut charts already
have their own dedicated 30/60/90-day bucketing.

### Rule Validation tab

`GET /rule-review` → `rule_review.html` + `rule_review.js`

Three-step workflow: define flows → select policy packages → review results.
- Resolves address and service objects for each ADOM to match flows against policies
- Performs path-relevance checks using live device routing + interface data via FMG proxy
- Integrates zone policy (via `app.zone_db`) for segmentation policy verdicts — reads `policy_db.json` directly, no external service required
- Generates FortiOS CLI snippets for new/modified rules
- Verdict categories: PERMITTED / MODIFIABLE / NEW_RULE_NEEDED / EXPLICITLY_DENIED

#### AI Assist mode

Alongside the bulk CSV/XLSX table workflow above, the Rule Validation tab offers an
**AI Assist** panel for single-request change analysis: an engineer describes one
change (source/destination/service/target firewalls, plus optional ticket ID and
justification) and gets back a deterministic verdict, an AI-written narrative
report, and a peer-review package.

**`app/planner/`** — the deterministic change-planning engine, ported from
`~/code/github/ai/4tanalyst`'s `planner/` package (see
`app/planner/VENDORED_FROM.md` for full provenance, the exact source commit, and
the file-by-file adaptation table). It computes the verdict — the LLM never does.
Key modules: `models.py` (data classes), `matching.py` (address/service resolution),
`standards.py` (naming/risk/logging/approval lookups), `cli_gen.py` (FortiOS CLI
generation), `insertion.py` (rule placement), `fetch.py` (pulls live FMG + zone-policy
data), `engine.py` (`plan_change()` — the single entry point that ties it all
together). `catalogs.py` and `zone_adapter.py` (`ZoneDBAdapter`) are 4THealth+-native
adapters that let the ported engine call `app.fmg_client.FMGClient` and
`app.zone_db` in-process instead of over HTTP with separate credentials.

**Naming Standards admin UI:** `naming.yaml`'s `host`/`network`/`service`/`policy`
patterns are editable live from **Admin → Naming Standards** (no restart
required) — `app/naming_standards.py` validates and atomically persists
edits, `app/planner/naming_template.py` renders `<TOKEN>`-style patterns
into real names, and `standards.py::object_name()`/`policy_name()` call it
instead of hardcoded f-strings. Scope is deliberately limited to these 4
types — FQDN/wildcard-FQDN/FQDN-group naming
(`app/planner/engine.py::_fqdn_object_name`/`_fqdn_group_name`) keeps its
own hardcoded, security-hardened sanitization and is not
admin-configurable; `address_group`/`service_group`/`nat_rule`/`vip`
entries in `naming.yaml` remain documentation-only since nothing generates
names for them. See `docs/naming-conventions.md` for the token reference
and example patterns.

**`app/llm/`** — a thin, provider-agnostic narration layer (`get_provider()` in
`app/llm/__init__.py`) that turns the planner's already-computed structured result
into prose. The LLM only explains the plan — it never computes or edits any value
in it. `AI_PROVIDER` in `.env` selects the backend: `claude` (default,
`claude_provider.py`), `codex` (`codex_provider.py`), or `ollama`
(`ollama_provider.py`, local or cloud via `OLLAMA_HOST`/`OLLAMA_MODEL`). Every
provider implements the same `LLMProvider.narrate(system_prompt, user_prompt) ->
str` interface (`app/llm/base.py`) and raises `LLMError` on any failure — the
route catches this and returns the deterministic plan with a
`narrative_error` note rather than losing the result.

**Feature flag:** AI Assist is off by default, gated by the `ai_assist_enabled`
setting in `app_settings.json` (same atomic-write pattern as
`external_api_enabled`). Toggle it in **Admin → AI Assist**. `GET
/api/rule-review/ai-assist-status` reports current availability to the frontend;
when disabled, the panel stays visible but shows a disabled notice and disables
the submit button (the form itself is not hidden).

**Required setup files:** `app/planner/standards.py` reads `naming.yaml` and
`review_requirements.yaml` from the project root (both gitignored, runtime
data — same pattern as `policy_db.json`). Copy the tracked examples before
using AI Assist: `cp naming.example.yaml naming.yaml` and `cp
review_requirements.example.yaml review_requirements.yaml`, then edit them to
match your team's actual naming/approval standards. A missing file surfaces as
a `502` with an actionable message (`PlannerDataError`) rather than a raw
`FileNotFoundError`.

**Endpoint:** `POST /api/rule-review/ai-assist` — body: `{ src, dst, service,
firewalls: [{device, adom}], ticket_id?, justification?, src_group?, dst_group? }`.
Runs `plan_change()` against live FMG data, then narrates the result with the
configured provider. Returns `{ plan, narrative, narrative_error, path_relevance
}` — `plan` (the deterministic verdict) is always present; `narrative` is
best-effort and `narrative_error` explains why it's null on failure. FMG API
errors (`FMGError`, e.g. an authentication or JSON-RPC failure) surface as
`502`; a raw network-level failure (e.g. connection refused) is not currently
wrapped as `FMGError` and would surface as a `500` — a known, separate gap in
`app/fmg_client.py`. The LLM call itself is never allowed to turn a good plan
into a lost result.

A third mode, **Hygiene Fix**, turns a completed Rule Hygiene run's findings
into deterministic remediations: paste or upload the findings (JSON or CSV,
from either the interactive Rule Hygiene export or a scheduled job's email
attachment) plus an ADOM + Policy Package, and `app/hygiene_fix.py`
re-fetches the live policy package, matches findings to live rules by
`policy_id` (flagging any that no longer match as "stale"), and generates
FortiOS CLI remediations per finding — every comment-changing fix appends a
`[HygieneFix YYYY-MM-DD]` traceability tag. Where a check has more than one
viable fix (Shadow: disable / reorder / narrow-scope; Over-Permissive:
disable / exempt), the engineer picks per-finding which option to use.
Findings are grouped by `policy_id` in the output (stable sort, ties broken
by original check-run order) so every finding against the same rule is
shown together, and each fix carries a `related_checks` list of the other
checks that also flagged that rule — surfaced in the UI and the downloaded
report as "Also flagged by: ..." — since two findings on the same rule can
recommend conflicting actions (e.g. shadow's "narrow scope, keep enabled"
vs. unhit's "disable"). When `_fix_unnamed` cannot derive a name from a
non-generic src/dst pair, it returns no automated fix (info-only, same
pattern as `missing_security_profile`) rather than applying a placeholder
string as the rule's actual name. The LLM narrates the batch for a peer
reviewer, same best-effort guarantee as the other two modes. **Endpoint:** `POST
/api/rule-review/ai-assist-hygiene-fix` — body: `multipart/form-data` with
`adom`, `pkg`, and one of `findings_text` / `findings_file`. Results can be
downloaded as a standalone HTML report (`<package>_<date>.html`) via the
"Download HTML Report" button — client-side only, no server round trip,
same as every other export in this app. This app is read-only throughout —
every generated CLI snippet is a human-reviewed suggestion, never applied.

### Zone Policy tab

`GET /zone-policy` → `zone_policy.html` + `zone_policy.js`

Self-contained network segmentation policy browser. No FortiManager connection required — all data comes from `policy_db.json` in the project root.

Three sub-tab panels, read-only for all users:
1. **Query Flow** — enter source/destination IPs (multi-line or comma-separated), optional service, get ALLOWED/BLOCKED/UNKNOWN verdict with governing rules
2. **Browse** — zone accordion list (searchable, filterable) + full policy table (filterable by access type/severity)
3. **Segmentation Health** — effectiveness score, open zone-pair list, and trust-boundary mismatch report (see below)

**AI narration** (`app/zone_ai.py`, reuses the `ai_assist_enabled` flag): `GET /api/zone/ai-status`; `POST /api/zone/query/explain` (body `{src, dst, service}`) **re-runs `zdb.run_query` server-side** and narrates it (cap 20 flow results, any client-supplied verdict ignored; 400 on malformed body); `POST /api/zone/segmentation-report/summarize` computes the report itself (all trust mismatches first, top 15 open pairs). Feature tags `zone_query_explain` / `zone_segmentation_summary`. 503 when AI is off (checked first) or `policy_db.json` is missing; never 500 on LLM failure. Buttons in `zone_policy.js` stay hidden unless ai-status is true; narrative rendered with `textContent`.

**Validate** and **Edit Database** live under **Admin → Zone Policy** (admin only) — see the Admin tab section below. This keeps the Zone Policy tab fully read-only for every user and consolidates all `policy_db.json` write operations in Admin.

Backend: `app/zone_db.py` is the single source of truth — query engine, validation, and all CRUD mutations. It writes back to `policy_db.json` atomically. Routes in `app/routes/zone_routes.py`:
- `POST /api/zone/query` — flow query (tab_required)
- `GET /api/zone/zones`, `GET /api/zone/policies`, `GET /api/zone/validate`, `GET /api/zone/segmentation-report` — read-only (tab_required)
- Zone/subnet/policy mutation routes — admin_required

**Segmentation Health report** (`zdb.compute_segmentation_report()`): for every ordered zone pair (A→B, A≠B), flags pairs with at least one `allow all` policy as "open"; score = `1 - open_pairs/total_pairs`, as a percentage. Also surfaces **trust-boundary mismatches** — pairs where both zones have an optional `trust_level` (0–100) set, the trust delta is ≥40, and an `allow all`/`allow only` policy connects them (e.g. a low-trust Guest zone with open access into a high-trust Server zone). `trust_level` is opt-in per zone; pairs are skipped from mismatch analysis unless both zones have it set, so an un-annotated database produces no false positives. Editable via **Admin → Zone Policy → Modify Zone Field** (`trust_level` in `ZONE_MUTABLE_FIELDS`), integer 0–100 or blank to clear.

Zone evaluation logic: block all > block only (service match) > allow only (service match) > allow all > implicit UNKNOWN. Zone hierarchy is supported via `parents[]` and zone name expansion.

**Access types:**
- `allow all` — permits all traffic between zones regardless of service
- `allow only` — permits traffic only if the requested service matches the policy's service list; non-matching services fall through to later rules (allowlist semantics)
- `block all` — denies all traffic between zones regardless of service
- `block only` — denies traffic only if the requested service matches the policy's service list (denylist semantics)

#### policy_db.json

Runtime data file (gitignored). Copy from a known-good source or build from scratch. Structure:

```json
{
  "zones": {
    "ZoneName": {
      "domain": "Default", "is_shared": false, "description": "",
      "subnets": [{"subnet": "10.1.0.0/16", "description": ""}],
      "children": [], "parents": [],
      "trust_level": 90
    }
  },
  "policies": [
    {
      "policy_set": "Corp", "from_zone": "ZoneA", "to_zone": "ZoneB",
      "access_type": "allow all", "severity": "high",
      "services": [], "description": ""
    }
  ]
}
```

#### Standalone production deployment

4THealth+ can run standalone (without FortiManager) if only the Zone Policy tab is needed. The only requirement is `policy_db.json`. All other tabs degrade gracefully when FMG is unreachable. To deploy standalone (an admin account is needed to reach Admin → Zone Policy for validation/editing):

1. Copy `policy_db.json` to the project root
2. Create `users.json` with at least one account (`python manage_users.py add ...`)
3. Set `SECRET_KEY` and optionally `FMG_PRIMARY_HOST` in `.env`
4. Generate TLS certs: `openssl req -x509 -newkey rsa:2048 -keyout certs/key.pem -out certs/cert.pem -days 365 -nodes`
5. Run: `gunicorn --workers 2 --threads 4 --worker-class gthread --bind 0.0.0.0:5443 wsgi:app`

### Network Diagram tab

Phases 1 (FMG config), 2 (Live link status) and 3 (Export) of the Network Diagram plan; user guide in `docs/network-diagram.md`. Tab key `network_diagram`.

- `app/network_diagram.py` — pure engine: `normalize_interface`, `normalize_phase1`, `build_graph(adom, selected, others, mode=, generated=, warnings=)`. Subnet links need exact network equality across firewalls, at least one picked end, and a prefix of /30 or longer or every end role `wan` (larger shared LANs only warn). IPsec links match remote-gw to another firewall's interface IP and merge both directions; unmatched tunnels become stubs (`dialup` for dynamic). vdom-link pairs `<name>0`/`<name>1` become links. Peers are unpicked firewalls at a link end, drawn with only their linked ports. Clouds sit between consecutive unconnected components. Selection order is kept.
- `app/network_diagram.py` live mode — `apply_live(graph, live)` marks the config graph in place: `fw.live.state` (`ok`/`partial`/`offline`/`unreachable`), pill `live` (`up`/`down`/`admin-down`/None; config admin-down wins, unlisted VLAN follows parent, unlisted aggregate up if a member is up, loopback up), link `status` (any end down → down, all up → up; ipsec from `tunnel_states`, up wins), stub `status` (dial-up `up` with `clients` or `idle`).
- `app/network_diagram_data.py` — `collect(adom, names, devices, mode)` dispatches; `collect_live` = `collect_config` then `_read_live` per drawn firewall (skips `online is False`, from dvmdb `conn_status`), via `FMGClient.get_device_link_status` / `get_device_ipsec_status`. Never cached. `collect_config(adom, names, devices)`: thread pool (`WORKERS=8`), device-DB reads (`FMGClient.get_device_db_interfaces` / `get_device_db_ipsec_phase1` / `get_device_db_sdwan_members`, all `verbose: 1`) with proxy fallback (`source: "device"`) and `error: "unreadable"` when both fail; `MAX_SELECTED=12`, `PEER_SCAN_LIMIT=60`; unknown names raise `UnknownDevices`.
- `app/routes/network_diagram_routes.py` — page `/network-diagram`, `GET /api/diagram/adoms`, `GET /api/diagram/adoms/<adom>/devices`, `POST /api/diagram/adoms/<adom>/build` (`mode` `"config"` or `"live"`).
- `app/static/js/network_diagram.js` — plain-SVG layout and drawing (IDs `nd*`, CSS `.nd-*` in `style.css`); Hide IPs is client-side only. Footer text from `NETWORK_DIAGRAM_FOOTER`. Export: clones `#ndSvg` at full bounds, gathers `:root` + `.nd-` rules (no hover/focus/dark), logs via `POST /api/diagram/adoms/<adom>/export-log` (app_log only), prints through an off-screen `srcdoc` iframe.
- `app/network_diagram_details.py` — the **Full details** card for one firewall (`GET /api/diagram/adoms/<adom>/devices/<name>/details`): dvmdb record + `get_device_policy_package`, then (unless dvmdb `conn_status` says offline) monitor reads in a 4-worker pool through `FMGClient.get_device_monitor_strict` / `get_device_monitor_list` / `get_device_ipsec_status`: resource/usage cpu, mem, session; interface link state; IPsec; IPv4 route count; BGP/OSPF neighbors; license (retried under a non-root `mgt_vdom`). A failed read is listed in `unread` and its part is `null` ("not read" on the card, never 0). HA members come from dvmdb `ha_slave`. Never cached server-side; the JS keeps cards per drawing (`state.cards`, cleared on Draw/ADOM change). The card renders with DOM builders in `network_diagram.js` (`openCard`/`renderCard`, modal `#ndCardModal`), masks IPs with Hide IPs, and carries the footer.
- `app/static/js/network_diagram_export.js` — pure string builders (`buildHtml`, `buildPrint`, `pageSlices`, `fileName`, `scrubIps`); Node tests in `tests/js/network_diagram_export.test.js`, run by `tests/test_network_diagram_export.py` when `node` is on PATH. Footer in every format; Hide IPs scrubs the whole finished document.
- Demo: `app/demo_data/network_diagram.json` (FMG device-DB shape) feeds three extra `Ent-1` firewalls in `app/demo_fmg.py`, which answers both the device-DB and proxy reads for them from the same seed. Seed fields `live_down`, `tunnels_down` and `dialup_clients` drive the synthetic monitor answers for Live mode; `usage`, `bgp` and `ospf` drive the details card (other demo devices get deterministic resource/usage figures from `_usage` in `app/demo_fmg.py`).

### Map tab (Beta)

`GET /map` → `map.html` + `map.js`

Interactive Leaflet map displaying all managed devices in selected ADOMs. Device markers color-coded by health status (green/yellow/red/offline). Backend: `app/map_cache.py` maintains in-memory device cache with periodic refresh from FortiManager; `app/map_regions.py` provides regional grouping. Routes in `app/routes/map_routes.py`:
- `GET /map` — page (tab_required)
- `GET /api/map/devices` — device list with coordinates (filtered by ADOM access)

#### Map → Firewalls deep-link

`map.html` injects `window._canSeeFirewalls = {{ ('firewalls' in allowed_tabs) | tojson }}` before `map.js` loads. When `true`, each device popup includes a **View Details →** anchor linking to `/firewalls?device=<encodeURIComponent(device.name)>&adom=<encodeURIComponent(device.adom)>`. `firewalls.js` reads these params in `checkDeepLink()` at page load, pre-fills `#searchInput`, calls `doSearch()`, then auto-clicks the matching `[data-device]` button to open the detail modal. The URL is cleaned with `history.replaceState()` immediately after reading params.

#### Health status ledger

`#mapHealthLedger` is a `position:fixed` overlay (bottom-right, `z-index:1000`) populated by `updateHealthLedger()` in `map.js`. It counts `.status` values from the `allDevices` array and displays four `.ledger-item` spans using `.status-dot` color classes (`green`, `yellow`, `red`, `offline`). Called once from `loadDevices()` after `renderMarkers()`. Fleet-wide counts — not affected by ADOM filter.

New CSS classes added to `style.css`: `.map-health-ledger`, `.ledger-item`, `.map-popup-footer`, `.map-popup-details-link`.

### Config-Delta tab

`GET /pending-changes` → `pending_changes.html` + `pending_changes.js`

Shows FortiManager install-preview diffs per device. All operations are read-only — the tab triggers FMG's install-preview workflow but never pushes any configuration to devices.

**Workflow:**
1. Select ADOM → device table loads with sync status for every device (parallelised, 10-worker thread pool).
2. Optionally filter by name/IP, or check **Pending only** to show only devices with outstanding changes.
3. Click a device row → diff panel fetches and renders the per-VDOM CLI diff.
4. Click **+ Add to Export Queue** to stage the diff for bulk export.
5. Export the queue as CSV, JSON, or PDF.

**Status fields per device:**

| Field | Values | Meaning |
|---|---|---|
| `conf_status` | `insync` / `outofsync` | Device config vs. FMG database |
| `db_status` | `modified` / `nochange` | FMG database has changes not yet installed |
| `pkg_status` | `modified` / `nochange` | Policy package modified but not yet installed |

Table rows show a single compact badge (highest-priority state). The diff panel header shows all three badges simultaneously.

**Diff generation:** `get_install_preview()` in `app/fmg_client.py` chains four FMG JSON-RPC calls: stage the modified package (`/securityconsole/install/package`, `flags=["preview"]`) → generate the combined preview (`/securityconsole/install/preview`) → fetch the CLI text (`/securityconsole/preview/result`) → cancel the pending-install lock (`/securityconsole/package/cancel/install`). `get_package_info()` treats FMG 7.6.x's `"conflict"` package status the same as `"modified"` for staging purposes (7.4.x never returns `"conflict"`). `preview/result` is looked up first by the `install/preview` task's own ID (the key confirmed working on FMG 7.4.10), falling back to the staging task's ID if that returns no diff (required on FMG 7.6.7) — this fallback ordering was reverse-engineered by capturing FMG 7.6.7's own GUI JSON-RPC traffic. `parse_preview_diff()` then parses the raw CLI text into `{type: "add"|"remove"|"modify", line: str}` objects grouped by VDOM.

**Serialisation and timeouts:** FMG keeps ONE staged install-preview at a time, and that holds across ADOMs (a second user's stage task timed out at 120s on FMG 8.0.2 when it overlapped another; an interactive click during a scheduled job made both previews lose their diff). `get_install_preview()` therefore takes an OS file lock (`flock`, `_adom_preview_lock`, one lock file per **FortiManager**, not per ADOM; the ADOM argument only appears in the timeout message) around the staging cycle only — the read-only prelude runs outside it — so concurrent previews from any thread, gunicorn worker, **or the collector** (when web and collector share `/tmp`, i.e. no `PrivateTmp=true` in either systemd unit; see `docs/deployment.md`) run one after another instead of colliding. Separate containers (the Docker rig) do not share it and are serialised only by FMG itself. Trade-off: previews in different ADOMs no longer run in parallel. `FMG_PREVIEW_TIMEOUT_SECS` (default 120) bounds one FMG task; `FMG_PREVIEW_LOCK_WAIT_SECS` (default 900) bounds the wait for the lock. The log line `install_preview diff_source=preview_task|stage_task taskid=…` records which task id supplied the diff (7.4.x answers on the preview task; 7.6.7 and 8.0.2 only on the stage task); paths that used to be silent now log too (`NO_STAGE_TASK`, `PREVIEW_REJECTED`, `NO_PREVIEW_TASK`, `result_error`, `result_empty_message`, a per-entry `entry:` line, `task_failed` with the FMG task line detail). App-log levels are `TRACE|DEBUG|INFO|WARN|ERROR` — `"WARNING"` is not a level and is silently dropped.

**Export queue:** Multiple devices can be staged before exporting. Changing ADOM clears the queue with a confirmation prompt. Each export includes a metadata header (ADOM, device list, timestamp, username via `PC_USER` template global).

**Routes in `app/routes/pending_changes_routes.py`:**
- `GET /pending-changes` — page (tab_required)
- `GET /api/pending-changes/adoms` — ADOM list (forti-prefix filtered, ADOM-access filtered)
- `GET /api/pending-changes/adoms/<adom>/devices` — device list with status fields
- `POST /api/pending-changes/adoms/<adom>/device/<device>/preview` — trigger + return parsed diff
- `GET  /api/pending-changes/ai-summary-status` — reports whether AI Summary is available (reads the `ai_assist_enabled` app-settings flag)
- `POST /api/pending-changes/adoms/<adom>/device/<device>/ai-summary` — body: `{ summary, vdoms }` — the parsed diff already held in memory from the preview task result; narrates it via `app/pending_changes_ai.py`; returns `{ narrative, narrative_error }`, never a 500 (400 if `vdoms` is missing or not a list)

AI Summary ("Summarize with AI" on the Config-Delta diff panel) reuses the
same `ai_assist_enabled` app-settings flag as Rule Validation's AI Assist,
Audit Review's AI Summary, and Rule Hygiene's AI Explain (Admin → AI
Assist) — there is no separate Config-Delta toggle.

### Scheduled Exports

Two scheduler modules support recurring exports: Config-Delta diffs (`app/config_diff_scheduler.py`) and Audit Review CIS audit results (`app/device_review_scheduler.py`). Both are APScheduler-based, persist jobs in gitignored JSON files, and are registered in `app/__init__.py` alongside other background schedulers.

#### Config-Delta Scheduled Jobs

`app/config_diff_scheduler.py` — APScheduler-based export engine supporting scheduled jobs on one or more days of the week. Persists jobs and run history in `config_diff_jobs.json` (project root, gitignored); jobs store `days_of_week` (array of day codes like `["MON","THU"]`) that APScheduler converts to a comma-joined lowercase cron string. Reuses `bulk_preview_adom()` from `app/routes/pending_changes_routes.py` for the actual FMG diff fetching.

`app/smtp_client.py` — stdlib `smtplib` wrapper. Config in `smtp_config.json` (project root, gitignored). `send_email()` raises on failure; `test_connection()` always returns a dict.

**Admin UI:** Admin → Scheduled sub-tab. SMTP form + jobs table. JS in `app/static/js/admin.js`.

**Persistence pattern:** Same as `app_settings.json` / `api_tokens.json` — atomic JSON writes via `app/atomic_io.py`, threading.Lock for concurrent access.

**Batched emails and run visibility:** each job has `batch_size` (devices per email, default 100, 1-500; a missing value means 100). An ADOM with more devices is sent as `[Part N of M]` emails: Part 1 keeps the full per-device summary and the AI Summary, later parts are short with their own attachment (`config-delta-<adom>-<date>-partNofM.<ext>`). A run record is written as `running` (`run_id`, `started_at`) when the job starts and updated in place (device counts, `emails_sent`) until it ends `ok`/`error`; `init_scheduler` marks `running` records whose per-job flock is free as `interrupted`, and `/admin/api/config-diff/jobs/<id>/status` also trusts the persisted `running` record because `_running_jobs` is per-process. Admin → Scheduled shows RUNNING…/INTERRUPTED.

**Run history pruning:** On each successful job execution, records older than `run_history_days` (default 30) are removed from `runs[]` in `config_diff_jobs.json`.

**AI Summary:** When `ai_assist_enabled` is on AND the job's own `ai_summary_enabled` field (default `true`) is also on, reports include an AI-generated summary section (best-effort — silently omitted if narration fails, never blocks report delivery). The section is also omitted entirely when no device in the run has any actual diff changes (e.g. a fully in-sync ADOM), so a no-op run never triggers an LLM call or shows empty prose. A narration failure is recorded as `ai_narrative_error` on the run history entry in `config_diff_jobs.json`. Per-job `ai_summary_enabled` lets a job be scheduled without incurring any LLM token cost even while the global AI Assist flag stays on for other features — toggled via the "AI Summary" checkbox on the job form in Admin → Scheduled.

#### Audit Review Scheduled Jobs

`app/device_review_scheduler.py` — APScheduler-based scheduler mirroring `config_diff_scheduler.py`.

Persists jobs in `device_review_jobs.json` (gitignored; copy `device_review_jobs.example.json` to create).

**Job schema:**
```json
{
  "id": "uuid",
  "name": "Weekly CIS Audit",
  "adom": "Enterprise Services",
  "days_of_week": ["MON", "FRI"],
  "time": "02:00",
  "checks": ["ntp_config", "trusted_hosts"],
  "check_params": { "ntp_config": { "expected_servers": "10.1.1.1" } },
  "email": "alice@corp.com, bob@corp.com",
  "format": "pdf",
  "enabled": true,
  "ai_summary_enabled": true,
  "runs": [...]
}
```

`checks`: list of check keys from `CHECKS_META`; empty list = run all 18.
`check_params`: only entries for parameterized checks; omitted keys = `CONFIG_MISSING`.
`email`: comma-separated string — `smtp_client._parse_recipients()` handles splitting.
`ai_summary_enabled`: default `true`; when `false`, the scheduled run never calls the LLM for its AI Summary section even if `ai_assist_enabled` is globally on — set per-job in Admin → Scheduled to avoid unwanted token spend on jobs that don't need narration.

**`bulk_device_review_adom(adom, checks, check_params, max_workers=4)`** in `app/routes/audit_review_routes.py` — session-free entry point for the scheduler. Uses `ThreadPoolExecutor(max_workers=4)`.

**Admin API endpoints** (all `admin_required`):

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/admin/api/audit-review/jobs` | List all Audit Review scheduled jobs |
| `POST` | `/admin/api/audit-review/jobs` | Create a new job |
| `PUT` | `/admin/api/audit-review/jobs/<id>` | Update an existing job |
| `DELETE` | `/admin/api/audit-review/jobs/<id>` | Delete a job |
| `POST` | `/admin/api/audit-review/jobs/<id>/run` | Trigger an immediate run |
| `GET` | `/admin/api/audit-review/jobs/<id>/status` | Get last run status / history |

**Scheduled report output:** Email reports include a **per-host summary table** at the top of both the email body and the attached file (HTML, CSV, and JSON formats), showing per-device counts for each result type: Device | PASS | FAIL | INSECURE | WARN | CONFIG_MISSING | INFO | Total. The per-check aggregate summary follows below the host summary in the email body. When `ai_assist_enabled` is on AND the job's own `ai_summary_enabled` field (default `true`) is also on, reports also include an AI-generated summary section (best-effort — silently omitted if narration fails, never blocks report delivery). Toggled via the "AI Summary" checkbox on the job form in Admin → Scheduled.

#### Rule Hygiene Scheduled Jobs

`app/rule_hygiene_scheduler.py` — APScheduler-based scheduler mirroring `device_review_scheduler.py`.

Persists jobs in `rule_hygiene_jobs.json` (gitignored; copy `rule_hygiene_jobs.example.json` to create).

**Job schema:**
```json
{
  "id": "uuid",
  "name": "Weekly Rule Hygiene",
  "adom": "Enterprise Services",
  "days_of_week": ["MON", "FRI"],
  "time": "03:00",
  "checks": ["unnamed", "unlogged"],
  "include_unused_objects": false,
  "batch_size": 20,
  "format": "html",
  "email": "alice@corp.com",
  "enabled": true,
  "runs": [...]
}
```

`checks`: list of check keys from `hygiene.CHECKS`; empty list = run all 9.
`include_unused_objects`: when true, fetches ADOM-level address/service catalogs once and runs `find_unused_objects()` per package.
`batch_size`: number of per-package report files per zip email (1–100, default 20). For ADOMs with more packages than `batch_size`, multiple emails are sent: email 1 has the full summary table + Part 1 zip; subsequent emails contain a `[Part N of M]` subject and the next zip.

**`bulk_hygiene_adom(adom, checks, include_unused_objects, max_workers=4)`** in `app/routes/hygiene_routes.py` — session-free entry point for the scheduler. Uses `ThreadPoolExecutor(max_workers=4)`. Scope member data (via `FMGClient.get_pkg_scope_members`) is used to determine the device name for file naming. Unlike the interactive `/api/hygiene/run` path, the scheduler does not overlay live per-device hit counts for the `unhit` check (too expensive across every package in an ADOM) and always pre-fetches address/service catalogs once per ADOM for the `shadow`/`redundant` resolvers, rather than only when those checks are selected.

**Admin API endpoints** (all `admin_required`):

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/admin/api/rule-hygiene/jobs` | List all Rule Hygiene scheduled jobs |
| `POST` | `/admin/api/rule-hygiene/jobs` | Create a new job |
| `PUT` | `/admin/api/rule-hygiene/jobs/<id>` | Update an existing job |
| `DELETE` | `/admin/api/rule-hygiene/jobs/<id>` | Delete a job |
| `POST` | `/admin/api/rule-hygiene/jobs/<id>/run` | Trigger an immediate run |
| `GET` | `/admin/api/rule-hygiene/jobs/<id>/status` | Get last run status / history |

#### NAT Report Scheduled Jobs

`app/nat_report_scheduler.py` — APScheduler-based scheduler mirroring `rule_hygiene_scheduler.py`. Persists jobs in `nat_report_jobs.json` (gitignored; copy `nat_report_jobs.example.json`). Job fields: `name`, `adom`, `days_of_week`, `time`, `format` (`csv|json|html`), `email`, `enabled`, `runs[]`.

Each run lists every NATted address in the ADOM and the rules using it, per policy package, as one emailed attachment. Rows carry a `Type`: **VIP** (inbound destination NAT; matched when the VIP name is in a rule's `dstaddr`, address groups expanded) or **IP Pool** (outbound source NAT; matched on a rule's `poolname`). VIPs come from the ADOM shared DB plus a per-device sweep; a per-device VIP only matches packages whose scope includes that device/VDOM. NAT objects no rule uses get one row with blank package/rule fields. Known limits: VIP groups and per-device IP pools are not matched. Run history shows last run time and ok/error status in Admin → Scheduled → NAT Report Jobs.

Admin endpoints (all `admin_required`): `GET/POST /admin/api/nat-report/jobs`, `PUT/DELETE /admin/api/nat-report/jobs/<id>`, `POST .../<id>/run`, `GET .../<id>/status`.

#### Package Change Alerts

`app/package_change_alerts.py` — not a scheduler: it is driven by `config_diff_scheduler._execute_job`, which calls `evaluate_alerts(adom, results)` right after `bulk_preview_adom()` returns (wrapped in its own try/except so an alert failure never fails the Config-Delta job or its digest email). It reuses those install-preview results — no extra FMG preview calls.

Rules persist in `package_change_alerts.json` (gitignored; copy `package_change_alerts.example.json`):
```json
{
  "id": "uuid", "name": "Policy owners alert", "adom": "Example ADOM",
  "packages": [], "email": "alice@corp.com", "format": "html", "enabled": true,
  "sent": { "<package>": "<sha256 of filtered diff>" }, "runs": [...]
}
```
`packages: []` = every package in the ADOM. Per run and per watched package: map devices to packages from scope members (device groups expanded via `get_device_group_members`), keep only `config firewall policy|address|addrgrp|service|vip` sections of each device/VDOM diff (`filter_policy_changes`), hash the result, skip if it equals `sent[package]`, otherwise send one email with attachment 1 (filtered diff) and attachment 2 (policy report built by `rule_policy_scheduler._bulk_policy_adom` / `_build_attachment_rp`, live hits off). `sent[package]` is written only after a successful send; it is cleared only when the package has no policy diff **and** every target device previewed successfully. If any target device errored or is missing from the preview results, or the package is not found in the ADOM, the package is skipped for that run with state untouched (noted in `runs[].skipped`). `filter_policy_changes` uses indentation as well as config/end depth, because `parse_preview_diff` strips the first `end` of each VDOM block and real diffs arrive unbalanced.

The rules file is read by the collector (which runs Config-Delta jobs) and written by the web admin UI, so `docker-compose.yml` bind-mounts it into **both** services.

**AI Summary:** when `ai_assist_enabled` is on AND the rule's `ai_summary_enabled` (default `true`) is on, each alert email includes an AI summary (`_ai_summary_html`, reusing `pending_changes_ai.build_diff_narrative` with `feature="package_alert_summary"`). Computed after the dedupe hash and never part of it; failure never blocks the send and is recorded as `ai_narrative_error` on the run (status stays `ok`).

Admin endpoints (all `admin_required`): `GET/POST /admin/api/package-alerts/rules`, `PUT/DELETE /admin/api/package-alerts/rules/<id>`, `POST /admin/api/package-alerts/rules/<id>/test` (sample email; no FMG calls, no dedupe state). UI: Admin → Scheduled → Package Change Alerts (`admin.html` / `admin.js`, `pca*` functions).

#### Executive Briefing

`app/executive_briefing.py` (deterministic payload + narration) and `app/executive_briefing_scheduler.py` (weekly email). Config in `executive_briefing.json` (gitignored; copy `executive_briefing.example.json`): `{enabled, day (MON..SUN), time (HH:MM), email, last_payload, last_sent_at, runs}`, atomic via `app/atomic_io.py`.

- **Payload:** `build_executive_payload()` in `app/routes/external_api_routes.py` is the single assembly of the `/external/api/executive/summary` payload (the route just returns it). `briefing_payload()` narrows it to an **allow-list** (`KPIS`: hygiene score, version compliance %, pending diffs, online/total, backup ok/stale/never, license licensed/expired/unknown + expiring 30/60/90, PSIRT counts, HW-EOS counts, silent devices) of numbers only (anything non-numeric, including bools, becomes `null`), plus `freshness` per section (`hygiene`, `device_sweep`, `pending_status`, `device_backup`, `license_status`, `psirt`) with `stale` = missing or older than `STALE_HOURS` (48). `infra`, `by_adom`, device names, details lists and AI-usage fields never reach the LLM. Week-over-week `compute_deltas()` is plain Python against `last_payload` (the stored allow-listed snapshot, so no device names are persisted either). `build_briefing()` narrates via `safe_narrate(..., feature="executive_briefing")`; the prompt says cite figures verbatim and flag `stale_sections`.
- **Email:** `run_briefing()` always sends the deterministic KPI table (current / previous / change, stale rows marked) and a freshness table; the AI Summary (HTML-escaped) is added only when `ai_assist_enabled` is on and narration succeeds (failure recorded as `ai_narrative_error`, status stays `ok`). `last_payload` is written only after a successful send. No recipients or SMTP not configured → an `error` run record, never a crash. A file lock stops concurrent runs.
- **Where it runs:** registered in `start_all_schedulers()` beside the other email schedulers, so in the split deployment it runs in the **collector**. The web admin UI writes the file, so `docker-compose.yml` bind-mounts `executive_briefing.json` into **both** services (same as Package Change Alerts), and the collector re-reads the file every 5 minutes (`_reconcile`, mtime check) to re-register its cron trigger — a schedule edit takes effect within 5 minutes without a restart. "Send now" and "Generate preview" run in the web process.
- **Admin endpoints** (all `admin_required`): `GET/PUT /admin/api/executive-briefing` (PUT validates `enabled` bool, `day`, `time`, `email` string → 400), `POST /admin/api/executive-briefing/generate` (on-demand `{narrative, narrative_error, deltas, stale_sections}`, no email, nothing saved; 503 when AI off; 502 if the payload cannot be assembled), `POST /admin/api/executive-briefing/send-now` (synchronous; 502 with the run's error). UI: Admin → Scheduled → Executive Briefing (`eb*` in `admin.js`); the Generate preview button is hidden unless `/admin/api/settings` says AI Assist is on (fails closed), the schedule form always shows.

### External API

`app/routes/external_api_routes.py` — blueprint at `/external/api/`

Provides read-only zone policy access to external programs (e.g. FW-Analyst) via bearer token authentication. No browser session is required.

**Feature gate:** The external API is disabled by default. Enable it in **Admin → External API** — this writes `{"external_api_enabled": true}` to `app_settings.json`. Disabling it returns 503 on all `/external/api/` requests without touching token records.

**Authentication:** Every request must include `Authorization: Bearer <token>`. Tokens are created in Admin → External API → New Token. Plaintext is shown once; only the SHA-256 hash is stored in `api_tokens.json`.

**Endpoints (all read-only):**
- `POST /external/api/zone/query` — same payload/response as internal `/api/zone/query`
- `GET  /external/api/zone/zones` — zone list
- `GET  /external/api/zone/policies` — policy list
- `GET  /external/api/executive/summary` — fleet-wide metrics for the 4tExecutive dashboard (hygiene score, version compliance %, pending config-diff count, firewall online count/total); backed by `app/executive_summary_cache.py`, which runs TWO independent scheduled sweeps at different cadences — a cheap device sweep (online count, version compliance, pending diffs; default every 15 min, `EXEC_SUMMARY_REFRESH_MINUTES`) and an expensive hygiene sweep (downloads every policy in every ADOM; default every 60 min, `EXEC_SUMMARY_HYGIENE_REFRESH_MINUTES` — raise this in large environments to reduce FMG load). Each sweep only updates its own fields in the shared store, so a slow hygiene sweep never blanks out fresh device data. The payload also includes `lifecycle` (hardware EOS, from the device sweep), `change_control` (admin audit-log aggregation, hourly), `psirt` (persisted advisory exposure), `device_backup`, and `license_status` (see below) — each sourced from its own independent module/cadence, not the device sweep's 15-min loop.

**CSRF:** `/external/api/` requests are exempt from CSRF validation (bearer token is the auth mechanism, no session cookie exists).

**Supporting modules:**
- `app/app_settings.py` — atomic read/write of `app_settings.json` (feature flags)
- `app/api_tokens.py` — token create/list/revoke/validate; tokens stored as SHA-256 hashes
- `app/executive_summary_cache.py` — background sweep computing the four executive-summary metrics; same pending|running|ok|error store pattern as `summary_job.py`
- `app/device_backup_cache.py` — daily sweep (`DEVICE_BACKUP_REFRESH_HOUR`/`_MINUTE`, default 02:00 local) computing device configuration backup age fleet-wide, feeding the `device_backup` executive-summary key: `{devices_backup_ok, devices_backup_stale_7d, devices_backup_never, collected_at}`. One `FMGClient.get_devices(adom)` call plus one `FMGClient.get_adom_revisions(adom)` call per non-forti\* ADOM (not per device — the revision endpoint is ADOM-scoped and returns every device's revisions in one list). `get_adom_revisions()`/`get_device_last_revision()` in `app/fmg_client.py` wrap `GET /dvmdb/adom/<adom>/revision` — confirmed live against a lab FMG-VM64-KVM (v7.6.7-build3737) on 2026-09-11; each revision's `name` field embeds the device name as a literal `<device>-` prefix (e.g. `FortiWiFi-71G-New_2026-08-27-07-03-18-PDT`), used to match revisions to devices. Only one real revision was observed in the lab (single device, single snapshot) — see `docs/superpowers/specs/2026-09-10-device-backup-age-spike.md` for the original spike and its resolution. Persisted to `device_backup.json` (gitignored, project root) after every successful sweep, same atomic-write/single-latest-record pattern as `app/change_control_cache.py`; a failed sweep leaves the prior result in place.
- `app/license_status_cache.py` — daily sweep (`DEVICE_LICENSE_REFRESH_HOUR`/`_MINUTE`, default 03:00 local — staggered after `device_backup`'s 02:00) computing fleet-wide FortiGate license status, feeding the `license_status` executive-summary key: `{devices_licensed, devices_expired, devices_unknown, details, devices_expiring_30, devices_expiring_60, devices_expiring_90, expiring_soon, collected_at}`. Unlike `device_backup_cache`'s one-call-per-ADOM bulk revision fetch, license status has no bulk FMG endpoint — one `FMGClient.get_device_license_status(adom, device)` proxy call per device, fetched with a 4-worker thread pool per ADOM (same concurrency pattern as `bulk_device_review_adom()`). `details` lists only non-`"licensed"` devices (expired or unknown), same "surface problems, not clean state" convention as `models_unknown`. `devices_unknown` is an aggregate bucket — `app/license_status.py::parse_license_payload()` actually distinguishes `"unknown"` (no payload at all — device unreachable) from `"unregistered"` (payload returned but no FortiCare registration found), and both `app/license_status_cache.py` and `_assemble_health()` (`app/routes/api_routes.py`) further promote `"unknown"` to `"offline"` when the device's own `conn_status` confirms it's down; `details` and `all_devices` carry the actual sub-status string, only the `devices_unknown` count itself folds all three together. `devices_expiring_30/60/90` and `expiring_soon` (`[{device, adom, expires, days_until}]`, sorted soonest-first) are a 30/60/90-day cumulative lookahead over currently-licensed devices — same "within N" convention as `lifecycle.devices_hw_eos_12m` below — computed by `license_status_cache.compute_expiring_soon()` from the sweep's full `all_devices` list *at request time* (not persisted alongside the sweep, so "days until" is always current) and consumed by 4tExecutive's Lifecycle & Support domain. Shares `app/license_status.py::parse_license_payload()` with the firewall detail panel's live license badge so both paths classify licenses identically. The [Device Versions tab](#device-versions-tab)'s License Status section reads the same sweep's `all_devices` (every device, every status, with firmware) directly via `app/routes/api_routes.py`, not through this executive-summary path. Persisted to `license_status.json` (gitignored, project root) after every successful sweep, same atomic-write/single-latest-record pattern as `app/device_backup_cache.py`; a failed sweep leaves the prior result in place.

**Admin endpoints added to `admin_routes.py`:**
- `GET/PUT /admin/api/settings` — get/set `external_api_enabled` and `executive_compliant_versions`
- `GET /admin/api/tokens` — list tokens
- `POST /admin/api/tokens` — create token (returns plaintext once)
- `DELETE /admin/api/tokens/<id>` — revoke token

### Pending Changes tab

`GET /pending-changes` → `pending_changes.html` + `pending_changes.js`

Shows FortiManager install-pending changes — config committed in FortiManager but not yet pushed to physical FortiGate devices. Uses the FMG Install Preview API (async task-based diff generation).

**Tab key:** `pending_changes`

**Workflow:**
1. Select ADOM → device list loads with sync status badges.
2. Optionally filter via search (name or IP) or "Pending only" toggle.
3. Click a device → right panel shows spinner while FMG generates the diff (10–60s).
4. Diff renders as CLI-format lines grouped by VDOM (add/remove/modify).
5. "Add to Export Queue" → chip appears in sticky footer bar.
6. Export queue: CSV, JSON, or PDF covering all queued devices in one document.

**`conf_status` integer-to-string mapping** (from FMG dvmdb):
- `0` → `"unknown"`
- `1` → `"insync"`
- `2` → `"outofsync"`

The "Pending only" toggle filters the device list by `conf_status`. It does not gate the preview call — clicking any device always triggers a live preview because `conf_status` can lag behind actual state.

**New FMGClient methods** (`app/fmg_client.py`):

`get_devices_with_sync_status(adom)` — calls `/dvmdb/adom/{adom}/device`; normalises `conf_status` integer to string.

`get_install_preview(adom, device)` — async three-step:
1. POST `/securityconsole/install/preview` → `taskid`
2. Poll `/task/task/{taskid}` every 2s until `percent == 100` (timeout: `PREVIEW_TIMEOUT_SECS = 90`)
3. GET `/securityconsole/preview/result/{adom}` → raw CLI diff text

`parse_preview_diff(raw)` — module-level helper; parses CLI diff into `{summary, vdoms, raw}`. **Implementation note:** The FMG preview output format must be verified against a real FMG instance — the parser in `_classify_lines()` may need adjustment based on actual output. The `raw` field is always returned so the frontend has an unprocessed fallback.

**Export queue pattern:** Export queue is client-side only (`exportQueue` array in `pending_changes.js`). Queue clears on ADOM change (with confirmation dialog). CSV/JSON/PDF exports cover all queued devices in one document.

**API endpoints:**
- `GET  /api/pending-changes/adoms` — ADOM list (filtered by access)
- `GET  /api/pending-changes/adoms/<adom>/devices` — device list with `conf_status`
- `POST /api/pending-changes/adoms/<adom>/device/<device>/preview` — trigger preview, return structured diff

### Admin tab

`GET /admin` → `admin.html` + `admin.js` (admin only)

Above the sub-tab bar, three **host resource graphs** (CPU/Memory/Disk) show
the resource usage of the host running this app, with a range-pill selector
(`1h/4h/12h/1d/7d/14d`). Sampled every 60s by `app/host_metrics.py`
(`record_sample()`, mirrors `app/ai_usage.py`'s SQLite pattern) into
`host_metrics.db` (gitignored, project root); a daily job prunes rows older
than 90 days. `GET /admin/api/host-metrics?range=` returns time-bucketed
`{cpu, mem, disk}` series. Charts are rendered as plain CSS/JS bar charts
(`admin.js`, `.hm-*` CSS classes) — same hand-rolled style as the AI Usage
chart, no charting library dependency. The Memory card shows an info-icon
tooltip ("Reflects host memory — container memory limit may differ.") when
`os.path.exists('/.dockerenv')` is true (passed to the template as
`in_docker`).

`GET /admin/api/host-metrics/ai-summary` computes deterministic 7-day
trend stats for CPU/mem/disk (`app/host_metrics_ai.py::compute_trend()` —
plain arithmetic, no LLM) plus the 7-day AI Assist usage summary, then
narrates them via the configured LLM provider
(`build_trend_narrative()`); returns `{ trends, narrative,
narrative_error }` — narration failure degrades to `narrative: null` with
`narrative_error` set, never a 500. `503` if AI Assist is disabled. Reuses
the same `ai_assist_enabled` app-settings flag as Rule Validation's AI
Assist, Audit Review's AI Summary, Rule Hygiene's AI Explain, and
Config-Delta's AI Summary (Admin → AI Assist) — there is no separate
host-metrics toggle.

Sub-tabs: Groups & Permissions, Map Region Colors, External API, AI Assist,
Scheduled, Backup, **Zone Policy**, **Log Hygiene**, **API Self-Test**, Application Logs.

**API Self-Test sub-tab** — `POST /admin/api/fmg-selftest` runs `app/fmg_selftest.py::run_selftest()`,
a read-only registry of the FMG calls the app depends on (system status, ADOMs, resource/audit-log,
devices, revisions, packages, policies, objects, and a live-device proxy probe), against an
auto-picked sample ADOM/device/package. Each check reports `ok` / `denied` (FMG code `-11`, i.e. the
token's admin profile lacks access) / `error` / `skipped`, with the app feature that depends on it.
Use it after an FMG upgrade or token change. It never runs the install-preview chain (that stages a
package on the FMG) and never writes. When the sample device is unreachable via FMG (`device_proxy`
fails, e.g. FGFM tunnel down) the three live-device checks are `skipped`, not reported as passing.
It only runs on an explicit button click, never on page load. Add a call to `_CHECKS` to cover it. FMG 8.0 and later answer `/sys/resource/usage` and `/sys/audit-log` with -11 for *every* token (the paths do not exist there), so a `denied` on those is not a profile problem: `_GONE_IN_8_0` marks resource usage and the audit log *skipped* on 8.0+ (Change Control has no data source on 8.0: the GUI's `/gui/sys/event-log` is web-session-only; task history was considered and rejected as different data) (7.4/7.6 and an unknown version still run it), and `get_performance()` falls back to `/cli/global/system/performance`. Keep every 8.0 workaround gated on the old call failing or on `client.version`, so 7.4/7.6 behave exactly as before.

**Zone Policy sub-tab** — Validate and Edit Database (zone/subnet/policy
rule CRUD against `policy_db.json`) moved here from the Zone Policy nav tab
so all writes to `policy_db.json` are UI-gated to admins, not just API-gated
(see [Zone Policy tab](#zone-policy-tab)). The JS (`admin.js`, under
`// --- Zone Policy Edit ---`) is lazy-loaded the first time the sub-tab is
clicked and posts to the same `/api/zone/*` mutation routes as before — no
backend changes.

**Backup sub-tab** — remote transfer supports **SFTP, FTP, and SCP**
(`app/backup_scheduler.py::transfer_file()` / `test_connection()`). SCP uses
the `scp` PyPI package (`SCPClient`) over the same `paramiko` SSH transport
as SFTP; default port 22, same field set as SFTP (host/port/username/
password/remote dir) — no new form fields. The FTP-plaintext warning banner
only shows for `protocol === 'ftp'`. SFTP/SCP connect through `_ssh_client()`,
which loads the system `known_hosts` plus `BACKUP_SSH_KNOWN_HOSTS` (default
`ssh_known_hosts`) and uses `RejectPolicy`: never switch back to
`AutoAddPolicy`/`WarningPolicy`.
Backup passwords come only from `.env` (`BACKUP_ZIP_PASSWORD`,
`BACKUP_REMOTE_PASSWORD`) via `backup_engine.load_config()` /
`with_secrets()`; `save_config()` strips them and the config API never
returns or accepts them. Values an older version left in
`backup_config.json` are a read-only fallback until
`scripts/migrate_backup_passwords.py` moves them. Never write a password
back to that file.

**Error messages in responses** (`app/errors.py`) — never put `str(exc)` or
`f"...{exc}"` into a JSON response, page or stored record a user can read:
CodeQL flags it (`py/stack-trace-exposure`) and it can leak paths, hosts or
keys. Use `public_message(exc)` for errors this app raises on purpose
(`ValueError`, `KeyError`, `RuntimeError` from config checks, `LLMError`,
`FMGError`), `internal_error(component, "Fixed sentence", exc)` for anything
unexpected (logs the detail, returns the sentence), `connection_error()` for
SMTP/FTP/SFTP/HTTP connection tests (maps the failure type to a fixed message),
`ai_error()` for AI narration and `device_error()` for one device in a bulk run.

## Scale foundations (1,000+ FortiGates)

Design: `docs/superpowers/specs/2026-11-10-scale-1000-fortigates-design.md`; Phase 0 results: `docs/superpowers/measurements/`. Production is two systemd units (web + `app.collector`) on one RHEL host; Docker is only the Mac test rig (`docker-compose.rig.yml`).

- **Layer flags** (`Config.INVENTORY_CACHE`, `POLICY_STORE`, `AUDIT_SNAPSHOTS`, `JOB_QUEUE`, `NETWORK_LOOKUP_CACHE`; env of the same name, default off) select cached vs. legacy FMG paths one layer at a time. Parsing is `app.config._env_flag()`; never `importlib.reload(app.config)` in a test (it replaces the `Config` class other tests patch).
- **Shared store** (`app/collector_store.py`): path `COLLECTOR_DB_PATH`, journal `COLLECTOR_DB_JOURNAL` (`WAL`|`DELETE`); transient `database is locked` on first use is retried. `tests/conftest.py` points it at a per-test temp file. `scripts/verify_shared_store.py` is the crash/two-process proof.
- **FMG metrics** (`app/fmg_metrics.py`): every `FMGClient._post` is timed under a normalized URL key and flushed (~30 s) to the store as `fmg_metrics:<role>`; `GET /admin/api/fmg-metrics` shows web + collector. All FMG traffic must go through `_post` (`_get_paged` does, with `timeout=120`); a method that calls `_http.post` directly is invisible to metrics, the recorder and test transports. Metrics flush on a single-flight background thread (never on the FMG call path), web workers publish per-pid keys that the admin view merges, URL keys are capped at 500 (`<other>`), an FMG-level error (`status.code != 0`) counts as an error, and `FMG_METRICS=off` disables the whole thing.
- **FMG access layer** (`app/fmg_access.py`, F1): `FMGClient._post` uses one pooled `requests.Session` per process (`get_session`; `__exit__` must not close it), holds an in-flight slot only for the single HTTP round trip (cap `FMG_MAX_INFLIGHT`, default collector 8 / web 4, `0` = unlimited), and retries with jittered backoff (`FMG_RETRIES`, default 2; `get` on 5xx/timeouts/connection errors, any method only when the connection was never established, so an `exec` is never replayed). Backoff sleeps happen outside the slot. Retries, slot waits and peak in-flight show in the Admin FMG metrics (`access`). Tests that replace `client._post` bypass all of this; exercise the real `_post` with a fake `_http` session.
- **Inventory cache** (`app/inventory.py` facade, `app/inventory_cache.py` collector job, `app/inventory_store.py` tables; flag `INVENTORY_CACHE`): new code that needs ADOMs or devices calls `inventory.adoms(client)`, `inventory.devices(client, adom)`, `inventory.devices_with_sync_status(...)` or `inventory.pkg_status_lookup(client, adom)`, **not** the client, so it is served from the store when the layer is on and falls back to a live call (counted) when an ADOM is missing, older than `INVENTORY_MAX_AGE_SECS`, or the store is unreadable. Flag off = straight client calls. Results are copies; stored rows stay raw (`conf_status` ints) and `normalize_sync_status` builds the legacy strings. `forti*` ADOMs are never inventoried. Per-VDOM package status comes from one `GET /pm/config/adom/<adom>/_package/status` per ADOM (`FMGClient.get_adom_package_status`, `pkg_status_for`). Collector start-up goes through `app/boot_warmup.py` (`defer(name, fn, priority)`; inventory priority 0, then 1-3 staggered). Still live by design: PSIRT, the Rule Validation planner, `fmg_selftest`, Firewalls detail, policy package reads (Phase 4).
- **Config-Delta gating and hygiene cache** (Phase 3): `bulk_preview_adom` (scheduled runs only) calls `config_delta_gate.select_devices`, which skips a device only when its cached conf/db/package status is all clean and fresh (<= 2 x `INVENTORY_REFRESH_SECS`); anything pending/unknown/missing/stale is previewed, and every `CONFIG_DELTA_FULL_SWEEP_HOURS` all devices are (call `mark_full_sweep_done` only after a complete sweep). Gated devices still appear in results (`gated: true`); devices past `CONFIG_DELTA_JOB_BUDGET_SECS` come back as `status: "error"`, never clean. The single-device preview a user clicks stays live. The executive hygiene sweep runs `run_checks` once per package (`_package_hygiene`); with `POLICY_STORE` on it reuses `app/hygiene_pkg_store.py` rows (findings, score count, object-name sets, fingerprint) younger than a jittered `HYGIENE_PACKAGE_TTL_HOURS` and refetches the rest. `SyntheticFMG` now encodes `db_status` like FMG (0 unknown, 1 nomod, 2 modified).
- **Policy and object store** (Phase 4; `app/policy_store.py` tables, `app/policy_cache.py` collector job, `app/policies.py` facade; flag `POLICY_STORE`): new code that needs policy packages, a package's policies, policy blocks or firewall objects calls `app.policies` (`packages`, `policies`, `pblock_policies`, `objects(client, adom, kind, scope)`, `pkg_settings`, `pkg_scope`, `package_state`, `package_counts`, `generation`, `data_as_of`), **not** the client; flag off or `fresh=True` is a straight client call, a missing/stale row costs one counted live call. The collector is the only writer: strict fetchers (`get_*(..., strict=True)`, `get_objects`) so a swallowed FMG error is never stored as "empty", an answer that would empty a non-empty table is held back once, and the shared global objects are fetched once per cycle. Package settings and scope come from the stored package-list entries. A package's "Refresh" and Rule Lookup's refresh enqueue `policy_refresh_request` rows the collector serves (`/api/policy-store/status`, `/api/policy-store/refresh`). Stays live by design: Package Change Alerts' report and package targeting, the Rule Validation planner and `analyze_flows`, `log_hygiene`, PSIRT, per-device proxy reads (hit counts, per-device VIPs, interfaces). Rule Lookup's in-process index is rebuilt only when `policies.generation(adom)` (content fingerprints) changes. `scripts/verify_policy_store_load.py` is the size/concurrency proof.
- **Device audit snapshots** (Phase 5; `app/snapshot_store.py` tables, `app/snapshot_cache.py` collector job, `app/audit_data.py` facade, `app/device_data.py` shared fetch; flag `AUDIT_SNAPSHOTS`): new code that needs per-device configuration for audits calls `audit_data.device_data(client, adom, device, keys, device_meta, live)`, **not** `client.get_device_*`; it returns `DeviceData(data, collected_at, source, per_key)` (`source` snapshot/live/mixed/inventory; `collected_at` is the OLDEST key). Flag off or `live=True` is the legacy live read and `live` never writes to the store. The collector captures a rolling batch every `AUDIT_SNAPSHOT_BATCH_MINUTES` (never captured first, then revision-newer-than-snapshot, then oldest) and keeps the last blob with exponential backoff when a device is unreachable; `_proxy` records swallowed proxy failures through `FMGClient.capture_proxy_failures()` so an error is never stored as an empty config. Device Review rows carry `collected_at`/`source` only when the flag is on; PSIRT reads through `app/psirt_adapter.py::SnapshotFMGAdapter` (exactly the methods the vendored engine calls, anything else raises). `GET /api/audit-snapshots/status?adom=` feeds the coverage badge. Snapshots store raw getter output per data key, so a new check that uses existing `data_keys` needs no new capture. `scripts/verify_snapshot_load.py` is the size/concurrency proof.
- **Job queue** (Phase 6; `app/job_store.py` table `job`, `app/job_runner.py` collector executor, `app/job_handlers.py` kinds, `app/routes/job_routes.py` `/api/jobs`; flag `JOB_QUEUE`): long interactive actions run as jobs. Kinds today: `device_review` (`compute_device_review` in `audit_review_routes.py`) and `hygiene_run` (`compute_hygiene_run` in `hygiene_routes.py`); the synchronous endpoints call the same functions, so a job result equals the endpoint response. Add a kind by adding it to `job_handlers.KINDS`/`prepare`/`run` (and its tab to `KIND_TAB`). Web only enqueues, reads and requests cancel; the runner (tick every 2 s, cap `JOB_MAX_RUNNING`) is the only thing that claims and finishes jobs, fails jobs left `running` by a restart, and prunes after `JOB_RETENTION_DAYS`. Authorization: owner-only (admin sees all), `check_adom_access` re-applied on every read/cancel, foreign or unknown ids are the same 404, the job runs against the ADOM stored at creation, rows hold parameters only. The UI (`audit_review.js`) submits/polls only when `window._jobQueue` is set; flag off keeps the legacy per-device loop and synchronous hygiene call. `scripts/verify_job_queue.py` is the smoke proof.
- **Network Lookup cache** (`app/route_store.py` table `device_routes`, `app/route_cache.py` collector job, `app/network_lookup_data.py` reader; flag `NETWORK_LOOKUP_CACHE`, which also needs `AUDIT_SNAPSHOTS` for the interface half): see Rule Review → Network Lookup. New code that needs a firewall's routing table for a search reads `route_store.get_adom(adom)` through `network_lookup_data.collect_cached`; never put routes into `snapshot_store`. `.env`: `NETWORK_ROUTES_REFRESH_MINUTES` (30), `NETWORK_ROUTES_MAX_AGE_MINUTES` (90), `NETWORK_ROUTES_WORKERS` (4), `NETWORK_ROUTES_MAX_ROUTES` (50000). `scripts/verify_network_routes_load.py` is the size/speed proof.
- **Synthetic FMG** (`app/synthetic_fmg.py`): drop-in `_post` replacement generating a deterministic fleet; `scripts/measure_fmg_baseline.py` runs each background sweep once against it, `scripts/synthetic_fmg_server.py` serves it over HTTPS for the Docker rig, `scripts/fmg_spike.py` is the read-only lab-FMG probe (needs a token that can read dvmdb).

## Dependency management

This project uses `uv`. `uv.lock` is committed; `pyproject.toml` should be too. Do not use `pip install` directly — use `uv add <package>` to keep the lockfile in sync.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- For codebase questions, first run `graphify query "<question>"` when graphify-out/graph.json exists. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- A `.githooks/post-commit` hook automates this on every commit. One-time setup per clone: `git config core.hooksPath .githooks`.
