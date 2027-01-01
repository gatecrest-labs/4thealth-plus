# Changelog

All notable changes to 4THealth+ are documented in this file.

## [Unreleased]

### Deployment
- **Added: Helm chart for Kubernetes (GKE), 2027-01-01.** `charts/4thealth-plus/` deploys 4tHealth+ with one `helm install`, using the same objects, names and settings as the GKE Terraform in gatecrest-labs/terraform-scripts (deploy with one or the other). Secrets stay in a Kubernetes Secret you create, the data disk is kept on `helm uninstall`, and the ingress is off by default (use `kubectl port-forward`). `values-demo.yaml` runs demo mode with no FortiManager and no secret. A new CI workflow, `helm.yml`, lints and renders the chart.

### Network Diagram (firewall details card)
- **Added: Full details card.** Click a firewall on the diagram and press **Full details** in the side panel, or double-click the firewall, to open a card with its model, firmware, serial, management IP, FortiManager sync state, installed policy packages, VDOMs, HA mode and members, CPU, memory and session count, ports with no link, IPsec tunnels up or down (and dial-up clients connected), the IPv4 route count, BGP and OSPF neighbors, and FortiCare and FortiGuard license status. Works on peer firewalls too. See [docs/network-diagram.md](docs/network-diagram.md#full-details-card).
- **Read on demand, never stored.** The card is read when it opens (`GET /api/diagram/adoms/<adom>/devices/<name>/details`) and kept only until the next Draw; **Refresh** reads it again. A firewall FortiManager shows as disconnected is not asked through the proxy, so the card opens at once with FortiManager's inventory, HA members and packages. A read that fails says "not read" on the card, never zero, and the card lists which parts couldn't be read.
- **Hide IPs and the BCSI footer apply to the card.** The management IP and neighbor addresses are masked when Hide IPs is on, and the handling footer sits under the card.
- **Demo mode:** `FW-DAL-CORE`, `FW-MSP-EDGE` and `FW-BRANCH-07` have seeded CPU, memory, sessions and BGP/OSPF neighbors (`usage`, `bgp`, `ospf` in `app/demo_data/network_diagram.json`); every other demo firewall answers steady made-up CPU, memory and session figures.
- New `FMGClient.get_device_monitor_strict` and `get_device_monitor_list` read one FortiOS monitor resource through the proxy and raise on any refusal, so "zero" is never confused with "couldn't ask".

### Dependencies
- **Changed: minimum versions raised from Dependabot (2026-12-31).** anthropic 2.25.0, openai 3.76.1, APScheduler 3.11.4 and pysnmp 7.1.38, with `uv.lock` refreshed (it now pins openai 3.77.0). No code changes; lint and the test suite pass.

### Executive Summary
- **Changed:** `hygiene_score` is now the percentage of rules with no unnamed, unlogged, disabled, expired or never-hit finding. It was `1 − findings ÷ rules`, which counted one rule once per failed check and read 0 on small rule sets. Expect the value to step up on the first hygiene sweep after upgrading.

### Log-Based Rule Review
- **Added: "Observed in Logs" section.** The result now lists the distinct source IPs, destination IPs and ports FortiAnalyzer logged for the rule, even when the rule's own members are subnets, `all` or `ALL` and cannot be judged used/unused. Included in the CSV export. Each column paginates on its own (10/25/50/100 per page). Read-only; the used/unused verdicts are unchanged.

## [0.5.0] - 2026-12-18

### AI Assist (efficiency)
- **Added: identical AI requests are answered from a short-lived cache** (`AI_CACHE_SECONDS`, default 600, `0` = off; `AI_CACHE_MAX` entries, default 256). Clicking Explain twice on the same finding, or two people opening the same report, costs one call. The key covers the provider, model, system prompt and payload, so changed data is always a fresh call; only successful answers are kept; in memory only, per process.
- **Added: optional cheaper model for short features** (`ANTHROPIC_FAST_MODEL`, for example `claude-haiku-5-5`). Used only for natural-language Rule Lookup input, Rule Hygiene Explain, Zone query Explain and the host-metrics summary; reports and change summaries always use `ANTHROPIC_MODEL`. Empty (default) changes nothing.
- **Changed:** payloads sent to the model are compact JSON (no padding spaces), a little fewer input tokens per call. Haiku 5.5 is called with thinking off, Sonnet 5.5 with its lowest setting.

### AI Assist
- **Changed:** the default Claude model is now **`claude-sonnet-5-5`** (was `claude-sonnet-4-5`, which Anthropic has retired). Applies when `ANTHROPIC_MODEL` is not set; a value in `.env` still wins, so update it there too. Sonnet 5.5 runs with `thinking: {"type": "between_tools"}` (narration needs no up-front thinking, and thinking would otherwise eat the 2048-token limit); other models are called exactly as before.
- **Fixed:** AI Assist cost estimates: added Sonnet 5.5 ($2 / $10 per million tokens), Opus 5.5 and Haiku 5.5, and corrected the Opus 4.5 and Haiku 4.5 rates.

### FortiManager 8.0 (audit log)
- **Changed:** on FortiManager 8.0 and later Admin → API Self-Test reports **Audit log** as *skipped* ("no API on 8.0") instead of *denied*. FMG 8.0.3 has no API path for the admin audit log: `/sys/audit-log` answers -11 for every token, and the FMG GUI reads it through `/gui/sys/event-log`, which only works inside a web session (the API answers -6 "Invalid url"). **Change Control therefore stays empty on 8.0**; 7.4 and 7.6 are unchanged and still run the real call. Decision: leave it empty and document it rather than approximate it from task history.

## [0.4.0] - 2026-12-18

### Network Diagram (fix)
- **Fixed:** the **Export** menu showed open as soon as the page loaded, before anything was drawn and while the Export button was still greyed out. Its `display: flex` rule beat the `hidden` attribute; a `[hidden]` rule now keeps it closed, and the menu never opens while Export is disabled. It still closes on picking an option, clicking outside it, or Escape.

### Network Diagram (phase 3: Export)
- **Added: Export.** After drawing, **Export** offers **Download HTML**, **Save as PDF** and **Print**, each covering the whole diagram. The HTML file is self-contained (opens offline, with zoom, pan and Fit) and named `network-diagram-<ADOM>-<yyyymmdd-hhmm>.html`. PDF and Print use the browser's print dialog on a landscape layout with the header and footer on every page; wide diagrams split into pages of three firewall columns at one scale. Exports always use the light theme. See [docs/network-diagram.md](docs/network-diagram.md#export).
- **The BCSI / CIP-011 footer (`NETWORK_DIAGRAM_FOOTER`) goes into every format**, with a header naming the ADOM, firewalls, config or live, read time, who exported and when.
- **Hide IPs carries into exports.** Every IPv4 address in the finished file or print is replaced with `x.x.x.x`, and the header says so.
- **Every export is logged** (`POST /api/diagram/adoms/<adom>/export-log` writes who, ADOM, firewalls, format, mode and Hide IPs to the server log and Admin → Application Logs). Nothing else is stored.

### Network Diagram (phase 2: Live link status)
- **Added: Live mode.** The **Live** button now works. It keeps the topology from FortiManager's config and colors it by the state read now through FortiManager: a green or red dot per port (grey when admin down or not reported), green links when every end is up, red dashed links marked "down" when an end is down, tunnels up or down from the FortiGate's IPsec monitor, and dial-up stubs showing how many clients are connected. A VLAN that isn't listed takes its parent's state; an aggregate is up when a member is up. See [docs/network-diagram.md](docs/network-diagram.md#live-mode).
- **Offline firewalls fall back to config view.** A firewall FortiManager shows disconnected isn't asked and gets an **offline · config view** chip; one that doesn't answer gets **no live data · config view**; if only the tunnel read fails, **tunnels from config**. Each also adds a warning. Peers pulled into the drawing are read too.
- **New client calls** `FMGClient.get_device_link_status` (`/api/v2/monitor/system/interface?vdom=*`) and `get_device_ipsec_status` (`/api/v2/monitor/vpn/ipsec?vdom=*`), both reads through `/sys/proxy/json` that raise `FMGError` when the firewall can't be asked.
- **Not stored:** live state is read on each **Draw** and never cached. The details panel shows the live state of a port or firewall; CPU, memory and sessions stay on the Firewalls tab.
- **Demo mode:** synthetic live state for the diagram fleet (one `/30` link, one SD-WAN port and one tunnel down, two dial-up clients connected), set by `live_down`, `tunnels_down` and `dialup_clients` in `app/demo_data/network_diagram.json`.

## [0.3.1] - 2026-12-17

### FortiManager 8.0 self-test
- **Changed:** on FortiManager 8.0 and later Admin → API Self-Test reports **Resource usage** as *skipped* ("not used on 8.0") instead of *denied*. FMG 8.0 answers `/sys/resource/usage` and `/sys/audit-log` with -11 for every token, a Super_User included, because the paths do not exist there; the old message pointed at the admin profile, which is not the cause. 7.4 and 7.6 still run the real call, and an unknown version does too. CPU/memory on 8.0 already come from `/cli/global/system/performance`. The audit log (Change Control) is still unavailable on 8.0 and is being traced.

## [0.3.0] - 2026-12-17

### Documentation
- **Changed:** README now lists FortiManager **8.0.x** as tested (8.0.3 verified against a lab FortiManager) beside 7.4.x and 7.6.x, and shows an illustrative Network Diagram image (`docs/screenshots/network-diagram-example.svg`, fictional names and addresses). `docs/features.md` and `docs/network-diagram.md` gained the Network Diagram section and the same image.

### FortiManager 8.0 compatibility
- **Fixed:** FMG CPU/memory (Infrastructure page, non-SNMP path) on FortiManager 8.0.3. `/sys/resource/performance` and `/sys/resource/usage` answer -11 even for a Super_User token; `get_performance()` now falls back to `/cli/global/system/performance` and the parsers read its shape. `/sys/audit-log` (Change Control) is still refused on 8.0.3 and has no replacement yet.

### Network Diagram (phase 1: FMG config)
- **Added: Network Diagram tab** (`network_diagram`). Pick an ADOM and up to 12 firewalls and see them as a topology: ports, aggregates, VLANs and VDOMs with host IP and network, SD-WAN zone brackets, and lines for shared `/30` or WAN networks, IPsec tunnels (both directions drawn as one) and VDOM links. Unpicked firewalls that link to a picked one are drawn as peers; tunnels to other gateways and dial-up tunnels as stubs; a generic cloud sits between firewalls with no link found. Click to highlight and see details, zoom, pan, **Hide IPs**, **Show unaddressed**. See [docs/network-diagram.md](docs/network-diagram.md).
- **Reads FortiManager's device database** (`/pm/config/device/...`), so offline firewalls still draw; falls back to the proxy and marks the card when that read fails. Out-of-sync firewalls are flagged. New client calls `get_device_db_interfaces`, `get_device_db_ipsec_phase1`, `get_device_db_sdwan_members`, and a matching **API Self-Test** check.
- **Added: `NETWORK_DIAGRAM_FOOTER`.** Every drawing carries a BCSI / CIP-011 handling footer; set this to use your own wording.
- **Demo mode:** three diagram firewalls in `Ent-1` (`FW-DAL-CORE`, `FW-MSP-EDGE`, `FW-BRANCH-07`) with aggregates, VLANs, an HA pair, two VDOMs, SD-WAN and IPsec; `demo-viewer` gets the tab.
- **Not yet:** the **Live** link-state button and **Export** (HTML, PDF, print) are shown but off until phases 2 and 3. The details panel shows a summary card; the full live health card comes with phase 2.

### Security fixes from code scanning (CodeQL)
- **Changed (action needed): SFTP/SCP backup transfers now check the server's SSH host key.** They used to accept any key, so a backup and the server password could be sent to an impostor server. Keys come from the system `known_hosts` and the app's `ssh_known_hosts` file (`BACKUP_SSH_KNOWN_HOSTS`); an unknown or changed key is refused and **Test connection** says how to add it. Add the key of each existing SFTP/SCP target after upgrading, or its transfers will fail. Steps in `docs/backup.md`. FTP is unchanged.
- **Changed (action needed): backup passwords moved from `backup_config.json` to `.env`.** The ZIP encryption password and the FTP/SFTP/SCP server password were stored as plain text in `backup_config.json`. They are now `BACKUP_ZIP_PASSWORD` and `BACKUP_REMOTE_PASSWORD` in `.env`; the Backup tab shows whether each is set and no longer shows or accepts the values. Existing installs keep working with the old saved values, but the Backup tab warns and won't save settings until they are moved: run `python scripts/migrate_backup_passwords.py` (try `--dry-run` first), then restart. Steps in `docs/backup.md`.
- **Fixed: error text no longer reaches the browser.** About 75 places returned an exception's own text (`str(exc)`) in a JSON response or page, which can show file paths, host names or library internals. They now use `app/errors.py`: messages this app writes on purpose (bad input, missing setup, FortiManager status codes, AI setup problems) are still shown; anything unexpected is logged with its detail and the user sees a fixed sentence ending "Details are in the server log." Connection tests (SMTP, FTP/SFTP, 4tLog, FortiManager self-test, alert test emails) now say what kind of failure it was (name lookup, refused, timed out, TLS, sign-in) instead of the library's message. AI provider errors name the error type only.
- **Fixed: open redirect after sign-in.** A `next` link such as `/\evil.example` passed the check and browsers treat the backslash as a slash, so sign-in could forward to another site. Backslashes are removed and the target is rebuilt as a path on this site.
- **Fixed: Config-Delta preview task ids** from the URL are checked as UUIDs before a file path is built from them.
- **Fixed: slow regular expression** in the Rule Planner's protocol-list parsing (`tcp, udp and sctp`); a long run of spaces could make it backtrack for a long time.
- **Changed: the `CI` and `sensitive-string-check` workflows run with read-only repository access** (`permissions: contents: read`).
- **Not changed, by design:** RADIUS still uses MD5 because RFC 2865 requires it for password hiding, and a test that checks text with `in` is not URL handling.

### Demo mode
- **Added: demo mode (`DEMO_MODE=true`).** Runs the whole app on a built-in synthetic FortiManager (3 ADOMs, 24 FortiGates, policy packages and objects for the fictional Gatecrest Labs) with no `.env`, users or real FortiManager. Two sign-ins are seeded: `demo-admin` and `demo-viewer` (two ADOMs, five tabs), password `gatecrest-demo`. A banner shows on every page. See [docs/demo-mode.md](docs/demo-mode.md).
- **Guard rails:** the FortiManager client refuses any host not ending in `.demo.invalid`; the demo FortiManager answers reads only and refuses `set`/`add`/`update`/`delete`/install calls; Admin, Zone Policy, backup/restore, 4tSuite and PSIRT writes return HTTP 403; email, FTP/SFTP copies, the 4tLog lookup, AI Assist, SNMP and RADIUS are off, and the schedulers that send mail or copy files are not started. Users, groups and settings come from `app/demo_data/`; anything the app writes goes to a git-ignored `.demo-data/` folder. Pinned by `tests/test_demo_mode.py`.
- This is phase 0 of the Network Diagram tab plan, so the diagram can be shown in demo mode.

## [0.2.0] - 2026-12-17

### Network Lookup (ported from web/4thealth) with a cache
- **Added: Network Lookup** on the Rule Review page. Enter one IPv4 network (`x.x.x.x/x`) and see which firewall/VDOMs own it (an interface subnet matches), have a route to it, only cover it with a broader route, or have more-specific entries inside it. Firewalls that cannot be checked (offline, no data, query failed) are listed and counted, never reported as "no match". Ported from `web/4thealth` (`e5ab8b9`..`7542cd5`).
- **Added: cached answers (`NETWORK_LOOKUP_CACHE`, needs `AUDIT_SNAPSHOTS`).** Searches read stored interfaces (device snapshots) and routing tables (new `device_routes` table, refreshed by the collector every `NETWORK_ROUTES_REFRESH_MINUTES`, default 30) instead of querying every firewall, about a second for 1,000 firewalls. The result says how old the data is; **Re-check live** (`live: true`) queries every firewall now and never writes the stores. With the flag off, or `AUDIT_SNAPSHOTS` off, the lookup is fully live as upstream. A routing table over `NETWORK_ROUTES_MAX_ROUTES` (50000) is stored cut off and reported as incomplete.
- **Added:** `scripts/verify_network_routes_load.py` (store size and lookup speed, no FortiManager) and `scripts/probe_network_lookup_data.py` (read-only lab-FMG probe). The connected-route type (`connect`) is confirmed against a lab FortiWiFi; the blackhole markers are still unconfirmed.
- **Changed:** a more-specific interface subnet is listed once instead of also as its connected route, and a search that only finds networks inside the query now says so instead of reading as "no match" while listing rows.
- **Fixed (tests):** two order-dependent test failures. `inventory_store` now keys its schema-created memo on the file the connection actually opened (a leftover background thread could mark a new database as ready, giving "no such table"); the test suite resets the inventory counters per test and ignores a developer `.env` setting of `NETWORK_LOOKUP_CACHE`.

### Config-Delta preview reliability (ported from web/4thealth)
- **Fixed:** Config-Delta previews coming back empty ("No pending changes") or failing with `Install preview finish and status=ERROR`. FortiManager keeps only one staged install-preview at a time across ADOMs, so a click made during another preview or a running scheduled job made both lose their diff. The preview lock is now per FortiManager instead of per ADOM, so interactive previews, scheduled Config-Delta jobs and Package Change Alerts of any ADOM wait for each other (web and collector share it when no systemd unit sets `PrivateTmp`). Trade-off: previews in different ADOMs no longer run in parallel.
- **Fixed:** the `install_preview SKIP` log line used level `WARNING`, which the app logger does not recognise, so it was always dropped; it is now `WARN`.
- **Added:** `install_preview` log lines for paths that were silent: `NO_STAGE_TASK`, `PREVIEW_REJECTED`, `NO_PREVIEW_TASK`, `result_error`, `result_empty_message`, a per-entry `entry:` line and `task_failed` with the FMG task line detail.

### Shared security checks
- **Added: shared security checks.** `.github/workflows/security-checks.yml` runs the Gatecrest Labs shared security workflow (kept in `gatecrest-labs/.github`) on every pull request, on pushes to `main` and `develop`, and every Monday: CodeQL for Python, JavaScript and the workflow files, a gitleaks secret scan, and dependency review on pull requests. The checks warn instead of failing for now, so they do not hold up a pull request.

### Firewalls detail tabs & neighbor health
- **Changed: tabbed device detail.** The Firewalls device detail modal is now tabbed: **Overview** (FortiGuard, VDOMs), **Interfaces**, **Routing** (IPv4/IPv6 routes, BGP neighbors, BGP advertised prefixes, OSPF neighbors) and **Tunnels** (IPsec). The header, summary grid and tab bar stay pinned while the selected tab scrolls inside the window; the dialog is widened from 900px to 1100px.
- **Added: BGP/OSPF neighbor health.** Neighbor state is shown as a badge with an icon: BGP `Established` and OSPF `Full` are green, OSPF `2-Way` is amber, every other state is red, and unhealthy rows are tinted. Each neighbor table has a summary line (e.g. "3 of 4 Established · 1 down"), lists unhealthy neighbors first and has a **Problems only** filter. The Routing tab shows a warning count when any neighbor is not healthy.
- Front-end only: no API changes; neighbor state does not affect device health status on the list or map. Classifier helpers live in `app/static/js/neighbor_health.js` with Node tests in `tests/js/` (`node --test tests/js/*.test.js`).

### Config-Delta scheduled jobs: batched emails & run visibility
- **Added:** per-job **Devices per email** (`batch_size`, default 100, 1-500). Larger ADOMs are split into `[Part N of M]` emails; Part 1 carries the full summary and AI Summary, each part has its own attachment. Small ADOMs send one email as before; existing jobs default to 100.
- **Added:** a `running` run record is written when a job starts and updated in place (device counts, `emails_sent`); Admin → Scheduled shows RUNNING…. Runs orphaned by a restart become `interrupted`, and the status endpoint reports `running` correctly across gunicorn workers.

### AI features expansion
- **Added:** shared `app/ai_narrate.py` helper used by the new AI features.
- **Added: Rule Lookup Explain results.** A button on Rule Lookup results (shown only when AI Assist is on) narrates which rules would allow or deny the searched flow, flags broader/overlap matches as less certain and notes that all/negated rules were not evaluated. It sends the first 25 rows already on the page; no search or cache access.
- **Added: AI Summary in Package Change Alert emails.** Each alert email can carry a short AI-written summary of the package's pending policy changes. Per-rule "AI Summary" checkbox (default on) in Admin → Scheduled → Package Change Alerts; needs AI Assist on. Best-effort: a narration failure never blocks the email and is recorded as `ai_narrative_error` on the run. The summary does not affect the dedupe hash.
- **Added: Zone Policy AI explanations.** "Explain with AI" under Query Flow results narrates why each flow is ALLOWED, BLOCKED or UNKNOWN, citing the governing rule and the documented precedence; "Summarize with AI" on Segmentation Health lists the three highest-risk items and a suggested remediation order. Shown only when AI Assist is on. The server re-runs the query / recomputes the report itself, so the model never sees client-supplied verdicts; no CLI is produced.
- **Added: Executive Briefing.** Admin → Scheduled → Executive Briefing emails the fleet KPIs weekly (day, time, recipients) with week-over-week change computed in Python against the last briefing sent, plus a data-freshness table. With AI Assist on, a short AI summary is added below the table and a **Generate preview** button shows it on demand without sending. Only allow-listed numeric KPIs and freshness flags are sent to the model (no hostnames, device names, infrastructure targets or tokens); stale sections are flagged. The table is always sent; a narration failure never blocks the email. New `executive_briefing.json` (copy `executive_briefing.example.json`), bind-mounted into both web and collector. Internally, the executive-summary payload assembly is now `build_executive_payload()` (response unchanged).
- **Added: License renewal plan.** A **Renewal plan** button in Device Versions → License Status (shown only when AI Assist is on) groups devices per ADOM, most urgent first, tagged expired / <=30 / <=60 / <=90 days (license) and eos_12m (hardware end-of-support within 12 months, only for platforms in the EOS table; the platform travels with the persisted license sweep). The grouping is computed in Python and always shown; with AI Assist on, a short AI-written renewal order and batching is added (first 40 devices detailed, the rest counted; no prices or contract terms). Respects ADOM access. Plan is on-screen only (no export).
- **Added: Natural-language Rule Lookup input.** A "Describe what you're looking for" box above Rule Lookup (shown only when AI Assist is on) turns plain English into the Source, Destination and Port fields. Each field is re-checked with the same parsers the search uses (a bad value shows an error and fills nothing); the filled fields are highlighted with a "Parsed as:" line and you still press Search - it never searches on its own. Service names are not resolved until you search.
- **Changed: test isolation.** The test suite can no longer call a real LLM or write the project-root `ai_usage.db` (an autouse guard makes `get_provider` raise and points ai_usage at a per-test temp file). Package Change Alert summaries that come back empty are now omitted and recorded as `ai_narrative_error` rather than sending an empty "AI Summary" heading; Executive Briefing now requires recipients when enabled, and `ai_summary_enabled` on alert rules must be true/false.


### Scale foundations for 1,000+ FortiGates (all layers default off)
Four layer flags (`INVENTORY_CACHE`, `POLICY_STORE`, `AUDIT_SNAPSHOTS`, `JOB_QUEUE`) switch each area from live FortiManager reads to data the collector keeps in the shared SQLite store. With a flag off, behaviour is unchanged. Measured on a synthetic 1,000-device fleet, background FortiManager calls fell from 3,887.8 to 434.5 per hour (8.9x), and interactive Rule Review, Rule Lookup, hygiene, object lookups, Device Review and PSIRT workaround checks make no per-request FortiManager calls. Design: `docs/superpowers/specs/2026-11-10-scale-1000-fortigates-design.md`; results per phase: `docs/superpowers/measurements/`.
- **Added: FMG access layer.** One pooled session per process, a cap on in-flight calls (`FMG_MAX_INFLIGHT`), jittered retries (`FMG_RETRIES`; an `exec` is never replayed) and per-URL call metrics (Admin → FMG metrics, `FMG_METRICS=off` disables).
- **Added: `INVENTORY_CACHE`.** The collector keeps ADOMs, devices and per-VDOM package status; the dashboard, Map, Versions, Firewalls list and Config-Delta device list read it and fall back to a live call (counted) when data is missing or stale. Adds a staggered boot warm-up and a data-age badge with a Refresh button.
- **Added: Config-Delta gating.** Scheduled runs skip devices whose cached state is clean and fresh, with a periodic full sweep (`CONFIG_DELTA_GATING`, `CONFIG_DELTA_FULL_SWEEP_HOURS`, `CONFIG_DELTA_JOB_BUDGET_SECS`); a user-clicked preview stays live. Devices past the time budget are reported as errors, never as clean.
- **Added: `POLICY_STORE`.** Policy packages, policies, policy blocks and firewall objects are stored by the collector; a package's Refresh button and Rule Lookup's refresh queue a request the collector serves. The executive hygiene sweep reuses per-package results until a package changes or `HYGIENE_PACKAGE_TTL_HOURS` passes. Package Change Alerts, the Rule Validation planner, log hygiene and per-device reads stay live.
- **Added: `AUDIT_SNAPSHOTS`.** The collector captures each device's configuration (15 data keys) in a rolling window (`AUDIT_SNAPSHOT_WINDOW_DAYS`, default 7; served up to window + 1 day unless a device's FMG config revision is newer, which refreshes it within about an hour). Device Review and the PSIRT workaround checks read it; every row shows **Data as of** and **Source**, scheduled reports state the oldest data's age, a **Live (read devices now)** checkbox bypasses the store, and Audit Review shows "Snapshots cover N of M devices". A device FortiManager cannot reach keeps its last snapshot and is retried with backoff; a device answering 4xx/5xx is never stored as its configuration.
- **Added: `JOB_QUEUE`.** Device Review's Run Review and Hygiene Analysis's Run Analysis run as collector-executed jobs with progress, Cancel and resume after a page reload (`JOB_MAX_RUNNING`, `JOB_MAX_QUEUED_PER_USER`, `JOB_MAX_RESULT_BYTES`, `JOB_RETENTION_DAYS`). A user sees only their own jobs (admin sees all) and loses sight of a job once the ADOM is no longer accessible; jobs running during a collector restart are marked failed.
- **Added: proof tooling.** `scripts/measure_fmg_baseline.py` (`--inventory-cache --policy-store --audit-snapshots`), `scripts/verify_shared_store.py`, `verify_policy_store_load.py`, `verify_snapshot_load.py`, `verify_job_queue.py`, and a synthetic FortiManager (`app/synthetic_fmg.py`, `scripts/synthetic_fmg_server.py`). `docker-compose.rig.yml` now turns all four layers on for the Docker test rig.
- **Changed:** `FMGClient._proxy` can record swallowed device-read failures (`capture_proxy_failures`); `bulk_device_review_adom` and the Hygiene run endpoint now share functions (`compute_device_review`, `compute_hygiene_run`) with the job queue.
- **Operations:** run both systemd units with the same `.env`, restart both after changing a flag, and run the four proof scripts once on the RHEL host before enabling layers (`docs/deployment.md`). Rollback is turning a flag off and restarting.

### FortiManager 7.4 / 7.6 / 8.0 compatibility
- **Added: FMG version detection.** `FMGClient.version` reads the release from `/sys/status` (lazy, cached, `None` if unavailable) so code can branch on `>= (7, 6)`.
- **Added: Admin → API Self-Test.** A read-only check of the FMG calls the app depends on (system status, ADOMs, resource/audit-log, devices, revisions, packages, policies, objects, device proxy). Each reports ok / denied (`-11`, token profile lacks access) / error / skipped, with the feature that depends on it. Runs on an explicit click only and never stages an install preview.
- **Added: recorded FMG fixtures.** `FMG_RECORD_FILE` / `scripts/record_fmg_fixture.py` capture scrubbed JSON-RPC traffic; replay tests run the real client, the self-test and the install-preview chain offline against `tests/fixtures/fmg_8.0.2`. Add 7.4 and 7.6 captures the same way.
- The fixture scrubber also replaces UUIDs (device and object IDs) consistently, and `tests/fixtures/fmg_8.0.2` was re-recorded with it.
- **Added:** `FMG_PREVIEW_TIMEOUT_SECS` (default 120) and `FMG_PREVIEW_LOCK_WAIT_SECS` (default 900).
- **Changed: install previews are serialized per FMG + ADOM** with an OS file lock, covering every thread and gunicorn worker of a container (the collector container is still serialized only by FMG). A timeout now says the FMG may be busy. The log records whether the diff came from the preview or the stage task (7.4.x vs 7.6.7 / 8.0.2).
- **Changed: swallowed FMG failures are recorded** in `client.degraded` (performance, resource usage, audit log so far) and `FMGError` carries FMG's status `code`.
- **Fixed:** a device whose FGFM tunnel is down (`No tunnel`) was returned as if it were device data, producing blank license status; it is now a 502 with a `proxy_error`.
- **Fixed / Changed: one firmware-string formatter** (`format_fortios_version`) replaces seven copies. An unknown patch no longer shows as `v7.6.-1`, a string `os_ver` like `"7.0"` uses its leading integer, and a garbage patch value no longer raises.
- **Build:** `uv.lock` regenerated to match `pyproject.toml`.
- Verified against FortiManager 8.0.2 with FortiOS 8.0.2; no application change was needed for the 8.0 API.

### Added
- **Device Versions — Hardware Model charts:** bar charts under the firmware-version charts (global and per-ADOM) counting online physical units by model. HA clusters are expanded into individual members with Primary/Secondary badges; VM FortiGates group into "Virtual"; no model is "Unknown". New `/api/adoms/<adom>/units` endpoint; the global versions cache now stores `ip`, `serial`, `platform` and `ha_role` per unit.

### Changed
- **Renamed "Device Review" tab to "Audit Review"** and merged the Rule
  Review tab's Hygiene Analysis section into it. Internal tab key
  `device_review` → `audit_review`; URL `/device-review` → `/audit-review`.
  Audit Review now has three sections: **Device Review** (CIS/interface
  audit), **Hygiene Analysis** (policy package hygiene checks, moved from
  Rule Review), and **PSIRT Advisory Assessment** (unchanged location).
  Rule Review keeps Policy Rules, Object Lookup, Interface Lookup, and NAT
  Lookup.
- `/api/hygiene/adoms/<adom>/packages` (and `/packages/raw`) now accept
  either the `rule_hygiene` or `audit_review` tab key, since the package
  selector is shared by both pages; `/api/hygiene/run`,
  `/api/hygiene/unused-objects`, `/api/hygiene/ai-explain-status`, and
  `/api/hygiene/explain-finding` are now gated to `audit_review` only.
- Admin → Scheduled: "Device Review Jobs" section renamed to "Audit Review
  Jobs"; API path `/admin/api/device-review/jobs*` →
  `/admin/api/audit-review/jobs*`. Scheduled email subjects and reports
  updated from "Device Review" to "Audit Review". The underlying scheduler
  module, job file (`device_review_jobs.json`), and check-engine module
  (`app/device_review.py`) keep their filenames for backward compatibility.
- `tab_required` decorator now accepts multiple permission keys
  (`tab_required(*tab_keys)`), passing if the user has any of them.
- **Migration:** groups with `device_review` in `allowed_tabs` must be
  updated to `audit_review` (Admin → Groups & Permissions).

### Added
- **Package Change Alerts:** New Admin → Scheduled section. Rules watch policy
  packages in an ADOM and, at the end of each Config-Delta job run, email one
  message per package with a new pending policy diff (attachment 1:
  policy-section diff; attachment 2: policy "as is" with groups). Identical
  diffs are not resent; failed sends retry on the next run; device-group
  package scopes are expanded. Includes "Send test email". Rules live in
  `package_change_alerts.json`; endpoints under
  `/admin/api/package-alerts/rules*`. Ported from web/4thealth.
- **Dashboard ADOM Summary:** one tile per ADOM with firewall and rule counts
  (`adom_breakdown` in the summary job's store).
- **Map firewall search:** "Find firewall" box zooms to, opens and highlights
  a device marker, with not-found / hidden-by-ADOM feedback.
- **Zone Policy:** Query Flow results export (CSV/JSON/HTML); Admin → Zone
  Policy backup now also downloads the file, new Restore from Backup
  (`POST /api/zone/restore`, validated, auto-backs-up the live DB first), and
  a live rule preview when typing a policy index.
- **"Exempt" comment whitelist (Rule Hygiene):** add the word "Exempt"
  anywhere in a rule's comment (case-insensitive) and every hygiene check
  silently skips that rule on every future run — interactive and scheduled
  alike — no matter which checks are selected. Shadow/redundant analysis for
  *other* rules is unaffected: an exempted rule still counts as the
  earlier/broader rule when determining whether it shadows something else;
  only findings about the exempted rule itself are suppressed
  (`app/hygiene.py::_is_exempt()`, applied in `run_checks()`). Hygiene Fix's
  existing over-permissive "Exempt (keep enabled)" option already writes a
  `[HygieneFix EXEMPT YYYY-MM-DD]` comment tag — this closes the loop, so
  picking that fix now also stops the rule being re-flagged going forward.
- **Hygiene Fix findings grouped by rule:** the Hygiene Fix AI Assist mode's
  results (both the live view and the downloaded HTML report) are now
  stable-sorted by `policy_id` so every finding against the same rule is
  adjacent, instead of scattered in check-run order. Each finding also
  carries a `related_checks` list, surfaced as "Also flagged by: ..." in the
  UI, so a reviewer can catch two findings on the same rule recommending
  conflicting actions (e.g. Shadow's "narrow scope, keep enabled" vs.
  Unhit's "disable") before applying either.
- **Over-Permissive Rules check (Rule Hygiene):** flags enabled accept rules
  where 2 or more of the 3 traffic dimensions (source, destination, service)
  are set to ANY/ALL — `critical` when all three are unrestricted, `high`
  when exactly two are. Ported from the sibling
  [4THealth](https://github.com/Alski-MPLS/4thealth) repo.
- **Rule Hygiene Scheduled Jobs (Admin → Scheduled):** admins can create recurring
  Rule Hygiene audit jobs — choose an ADOM, select any subset of the 8 hygiene
  checks, optionally include unused-object analysis, set a day-of-week + time
  schedule, and email per-package reports (HTML, CSV, or JSON) as zip
  attachments. Jobs persist in `rule_hygiene_jobs.json` and are registered as
  APScheduler CronTriggers at startup, mirroring the existing Config-Delta and
  Device Review schedulers (`app/rule_hygiene_scheduler.py`). ADOMs with more
  packages than the configured batch size split into multiple `[Part N of M]`
  emails; the first carries the full per-package summary table. New
  `bulk_hygiene_adom()` session-free entry point in `app/routes/hygiene_routes.py`
  runs checks across all packages in an ADOM via a thread pool. Ported from the
  sibling [4THealth](https://github.com/Alski-MPLS/4thealth) repo.
- **PSIRT Advisory Assessment (Device Review tab):** New section — paste or
  upload a Fortinet PSIRT advisory email, get an LLM-assisted structured
  extraction (editable before running), then a deterministic per-device
  fleet scan across one ADOM or all accessible ADOMs: firmware version vs.
  the advisory's affected ranges, workaround-in-place verification against
  live FortiManager config, and exploit-aware priority scoring (CVSS band,
  Fortinet's own exploitation wording, CISA KEV catalog). Renders a
  self-contained HTML report. Ported from the sibling
  [4tanalyst](https://github.com/gatecrest-labs) `psirt/` package — see
  `app/psirt/VENDORED_FROM.md`. Enrichment against fortiguard.com/CISA KEV
  is opt-out via `PSIRT_ENRICHMENT_ENABLED` for air-gapped deployments. No
  disposition persistence in v1 — one-off analysis, same as NAT Lookup.
- 8 new Device Review CIS checks, ported from the sibling
  [4THealth](https://github.com/Alski-MPLS/4thealth) repo (18 -> 26 total
  checks): `admin_mfa`, `hostname_changed`, `admin_port_nondefault`,
  `prelogin_banner`, `timezone_set`, `vpn_weak_crypto`, `vpn_pfs`, and
  `vpn_ike_version`. The 3 VPN checks add `FMGClient.get_device_ipsec_phase1()`/
  `get_device_ipsec_phase2()` and new `ipsec_phase1`/`ipsec_phase2` data keys.
  Ported with upstream's same-day field-name fixes already applied
  (`admin-sport`/`adminsport` and `pre-login-banner`/`preloginbanner`
  fallback lookups, `None`-sentinel for timezone so a valid `0` isn't
  misread as unset).
- FQDN Allowlist mode in Rule Validation's AI Assist panel: submit a vendor's
  FQDN/wildcard-FQDN allowlist request — manual entry rows or an uploaded
  `.xlsx` sheet — and get a deterministic per-firewall coverage analysis plus
  proposed FortiGate CLI (address objects, destination group, policy) for
  anything not already covered, with the same best-effort LLM narration
  guarantee as the existing single-change mode
  (`app/planner/fqdn_intake.py`, `app/planner/engine.py::plan_fqdn_change`,
  `POST /api/rule-review/ai-assist-fqdn`). Existing `plan_change()` now
  rejects non-IP src/dst up front, pointing callers at `plan_fqdn_change()`.
- AI-generated trend summary on the Admin page's host resource graphs
  (CPU/Memory/Disk): deterministic 7-day trend statistics (percent change,
  slope, days-to-threshold projection) computed in Python, then phrased by
  the configured LLM provider on demand (`app/host_metrics_ai.py`,
  `GET /admin/api/host-metrics/ai-summary`). Reuses the existing
  `ai_assist_enabled` flag.
- AI-generated narrative summary for Config-Delta install-preview diffs, both
  on-demand (per-device "Summarize with AI" button) and in scheduled export
  emails (`app/pending_changes_ai.py`,
  `POST /api/pending-changes/adoms/<adom>/device/<device>/ai-summary`).
- Per-finding "Explain" action in Rule Hygiene Analysis: AI-written
  explanation plus a suggested FortiOS CLI remediation snippet for a single
  finding (`app/hygiene_ai.py`, `POST /api/hygiene/explain-finding`).
- AI-generated narrative summary for Device Review (CIS check) results, both
  on-demand and in scheduled email/PDF reports
  (`app/device_review_ai.py`, `POST /api/device-review/ai-summary`).
- AI Assist mode in Rule Validation: single-request change analysis powered by
  a ported deterministic planner (`app/planner/`) plus multi-provider LLM
  narration (`app/llm/` — Claude default, Codex, Ollama). Admin-gated via a
  new `ai_assist_enabled` setting; existing bulk CSV/XLSX workflow unchanged.
- Initial fork from [4THealth](https://github.com/) as the 4THealth+ base repository.
- Rebranded user-facing text (page titles, nav, CLI help, generated email/report
  content, documentation) from "4THealth" to "4THealth+". Internal identifiers
  (Python package name, systemd service name, Docker image/container names,
  file paths, RADIUS/AD literal values) intentionally left unchanged to match
  the existing deployment tooling.

### Fixed
- Hygiene Fix's "unnamed rule" remediation (`app/hygiene_fix.py::_fix_unnamed()`)
  fell back to applying the literal placeholder string "Unknown -- Requires
  additional research" as the rule's actual name via `set name` whenever it
  couldn't derive one from a non-generic source/destination pair (e.g. a
  rule whose source is `all` but whose destination is a specific object) —
  the placeholder also exceeded the app's own 35-character name limit. It
  now returns no automated fix in that case (info-only "manual naming
  required" explanation), matching the existing `missing_security_profile`
  pattern.
- NAT Lookup only searched ADOM-level shared VIP/IP-pool objects, missing
  VIPs installed on an individual device but never promoted to the shared
  object database. It now also sweeps every device's own VIP table (all
  VDOMs, 10-worker parallel fetch via new `FMGClient.get_device_vip_objects()`)
  and merges the results, tagging each hit with its source device (blank =
  "shared"). Also fixes fragile field parsing that under-matched real FMG
  data: `extip` returned as a list or as a range (`"1.2.3.4-1.2.3.9"`) instead
  of a bare IP, and `mappedip`/`mapped-ip` returned as a plain string,
  list-of-strings, or list-of-dicts depending on FMG version/context. The
  response now includes an `objects_checked` summary (shared VIPs, device
  VIPs, devices scanned, pools) shown in the UI results header; the results
  table, filter, and CSV/JSON/PDF exports gained a Device column. Ported from
  the sibling [4THealth](https://github.com/Alski-MPLS/4thealth) repo.
- `FMGClient.get_device_policy_package()` only matched a policy package's
  scope member when it named the device directly, so devices that receive a
  package via device-group membership (not a direct scope entry) showed no
  installed package. Now resolves device-group scope members too, in three
  passes that avoid O(N) extra API calls: collect unmatched scope names,
  intersect with a single device-group-name lookup, then fetch members only
  for that small intersection. New `FMGClient.get_device_group_names()`/
  `get_device_group_members()`. Ported from the sibling
  [4THealth](https://github.com/Alski-MPLS/4thealth) repo.
- CLI injection in generated FortiGate config: FQDN/vendor/category-derived
  object, group, and policy names/comments were interpolated into generated
  CLI without escaping. Closed with two defense layers — input sanitization
  in `app/planner/engine.py` plus `_safe_cli_str()` escaping at every CLI
  generation sink in `app/planner/cli_gen.py`, including `policy_cli()`
  (shared with the pre-existing IP-based planning path).
- FQDN Allowlist mode's rendered CLI showed the literal `<TICKET_ID>`
  placeholder in every object/group/policy comment even when a real ticket
  ID was supplied — the substitution was never wired through. Fixed for
  both the FQDN and IP-based planning paths (`app/planner/cli_gen.py`,
  `app/planner/engine.py`).
- `app/planner/fetch.py`'s routing-table parsing read the *static route
  config* field names (`dst`/`device`) instead of the field names FortiOS's
  live monitor API actually returns (`ip_mask`/`interface`), so the
  default-route/interface-resolution fallback silently found nothing
  against real FortiManager data even when a default route was plainly
  visible in the Firewalls tab.
- FQDN Allowlist mode's destination-interface resolution now looks up the
  device's default route (`0.0.0.0/0`) directly instead of inferring it by
  longest-prefix-matching a hardcoded `8.8.8.8` sentinel IP against the
  routing table — avoids a false match against an unrelated, more-specific
  static route that happens to cover that one sentinel IP.
- FQDN Allowlist mode no longer emits a spurious "'ANY' is not a valid
  IP/CIDR" warning alongside the correct built-in-`all`-object warning when
  the source IP is `any`/`all`/a named object.
- FQDN Allowlist mode's result panel now shows a labeled summary (policy
  name, target package, interfaces, service) above the generated CLI,
  split into "New Address/Service Objects", "New Destination Group", and
  "New Policy" sections, instead of one unlabeled block of concatenated
  CLI (`app/static/js/rule_review.js`).
