# Demo mode

Demo mode runs 4tHealth+ on a built-in, synthetic FortiManager so the app can be
shown, screenshotted or tried out without a real FortiManager, real firewalls or
any configuration. Everything you see belongs to the fictional Gatecrest Labs.

```bash
DEMO_MODE=true uv run python wsgi.py
# Browse to http://localhost:5000 and sign in as demo-admin or demo-viewer,
# password gatecrest-demo
```

No `.env`, `users.json` or `groups.json` is needed. `SECRET_KEY` is optional: when it
is unset, demo mode picks a random one at start-up (sessions end on restart).

## What you get

- **A synthetic estate:** 3 ADOMs (`Ent-1` to `Ent-3`), 24 FortiGates on FortiOS
  7.6, some with extra VDOMs or HA members, 4 policy packages per ADOM with 40
  rules each, and address, service and VIP objects. It comes from one fixed seed,
  so every restart shows the same estate.
- **A diagram fleet:** three more firewalls in `Ent-1` with real-looking networks
  for the Network Diagram tab (`app/demo_data/network_diagram.json`).
  `FW-DAL-CORE` (HA pair, two VDOMs, an aggregate with VLANs) and `FW-MSP-EDGE`
  share a `/30` and an IPsec tunnel; `FW-BRANCH-07` is out of sync and has no link
  to the others, so it draws behind a cloud.
  In **Live** mode they get synthetic link state: the `/30`, one SD-WAN port and
  one tunnel are down, and two dial-up clients are connected. Their **Full
  details** cards show seeded CPU, memory, sessions and BGP/OSPF neighbors; every
  other demo firewall answers steady made-up CPU, memory and session figures.
- **Two accounts:**

  | User | Role | Sees |
  |---|---|---|
  | `demo-admin` | admin | Every tab and ADOM, Admin pages (read-only) |
  | `demo-viewer` | viewer | Ent-1 and Ent-2; Dashboard, Firewalls, Versions, Map, Rule Hygiene, Network Diagram |

- **Background jobs:** `RUN_SCHEDULERS` defaults to `inline` in demo mode, so the
  Dashboard, license and inventory caches fill on their own within a minute.
  Set `RUN_SCHEDULERS=off` to start faster with empty caches.
- **A banner** on every page and the demo sign-ins on the login page.

## Guarantees

Demo mode is safe to run anywhere. These are enforced in code and pinned by
`tests/test_demo_mode.py`:

1. **No real FortiManager.** `FMGClient` refuses any host that does not end in
   `.demo.invalid` (a reserved name that never resolves) and sends every call to
   the in-process `DemoFMG` (`app/demo_fmg.py`). `FMG_*` settings are ignored, and
   start-up stops if the seeded infrastructure targets name a real host.
2. **Read-only FortiManager.** `DemoFMG` answers `get` calls and FortiOS REST
   reads through `/sys/proxy/json`. Every other call (`set`, `add`, `update`,
   `delete`, installs, proxy `PUT`/`POST`) gets FortiManager's "no permission"
   error and is counted in `DemoFMG.refused`.
3. **No configuration changes.** Writes to Admin (`/admin/api/...`), 4tSuite
   linking, Zone Policy edits, backup and restore, and PSIRT advisory edits are
   answered with HTTP 403 and "Demo mode: changes are disabled". Read-only
   actions such as the FortiManager API self-test still work.
4. **Nothing leaves the box.** Email, FTP/SFTP backup copies, the 4tLog
   log-usage lookup, AI Assist and SNMP polling are off. The schedulers that send
   mail or copy files (Config-Delta, Device Review, Rule Hygiene, NAT and Rule
   Policy reports, Executive Briefing, backups) are not started. RADIUS sign-in is
   off.
5. **Your real files stay untouched.** Users, groups and settings are read from
   the seeds in `app/demo_data/`. Anything the app writes while it runs (caches,
   history, metrics databases) goes to `.demo-data/` in the project root, which
   is git-ignored. Delete that folder to start fresh.

## Known gaps

The synthetic FortiGates give simple answers: three LAN ports (`port1` to
`port3`, `10.0.1.0/24` to `10.0.3.0/24`) and a default route on every firewall, no
IPsec tunnels, no BGP or OSPF neighbors and no device groups. Tabs that depend on
richer data show little in demo mode. The three diagram firewalls are the
exception: they have aggregates, VLANs, SD-WAN members and IPsec tunnels.

## For contributors

- `app/demo.py` holds the guard rails: seed and runtime paths, the write block
  list (`blocked_write`) and `refuse_outbound()`, which outbound clients call
  first.
- A new outbound client (mail, file copy, webhook, AI) must call
  `refuse_outbound()` or return an error when `Config.DEMO_MODE` is on, and get a
  test in `tests/test_demo_mode.py`.
- A new JSON or SQLite store must be added to `_RUNTIME` (or `_SEEDED` for a
  read-only seed) in `app/demo.py`, so a demo never writes the real file.
- A new admin write route under a prefix that is not blocked must be added to
  `_BLOCKED_PREFIXES`.
