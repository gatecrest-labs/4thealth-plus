# Network Diagram

The **Network Diagram** tab draws the firewalls you pick in one ADOM as a topology:
each firewall as a card with its ports, aggregates and VLANs underneath, and lines
between firewalls that share a network or an IPsec tunnel. Nothing is changed on
FortiManager or the firewalls; every call is a read.

Two views share one layout. **FMG config** draws FortiManager's copy of the
config. **Live** draws the same topology and colors ports, links and tunnels by
their state right now, read from each firewall through FortiManager. **Export**
saves the drawing as an HTML file or a PDF, or prints it.

![Illustrative Network Diagram](screenshots/network-diagram-example.svg)

*Illustrative example with fictional names and addresses.*

## Using it

1. Pick an ADOM. FortiManager's own `Forti*` ADOMs are left out, and you only see
   the ADOMs your groups allow.
2. Open the firewall picker, search, and tick up to 12 firewalls.
3. Choose **FMG config** or **Live**.
4. Press **Draw**. Switching between the two redraws the same firewalls.

On the drawing:

- **Wheel** zooms, **drag** pans, **Fit** brings everything back into view.
- **Click** a firewall, a port or a link to highlight it and dim the rest. The
  details panel on the right shows what was clicked. For a firewall, **Full
  details** (or a double-click on the firewall) opens its
  [details card](#full-details-card).
- **Hide IPs** replaces every IPv4 address with `x.x.x.x` before you take a
  screenshot. It only changes what your browser shows.
- **Show unaddressed** adds ports that have no IP address. They are hidden by
  default, unless a VLAN under them has one.
- On a firewall with more than 40 addressed interfaces, each parent's VLANs fold
  into one `vlan × N` pill; click it to open the list.

### What each part means

| Drawn as | Meaning |
|---|---|
| Firewall card | Name, model, FortiOS version and HA mode. Chips flag an HA cluster, a peer, **config may differ from device** (out of sync in FortiManager), **read from device** (the FortiManager database read failed and the app asked the firewall instead) and **couldn't read** |
| VDOM band | Each VDOM's interfaces sit under their own label; the management VDOM is marked |
| Port pill | Interface name, VLAN ID, host IP and network (`x.x.x.x/x`). Aggregate, redundant and switch members are folded into their parent pill |
| Bracket | Ports in the same SD-WAN zone |
| Solid line | Two firewalls have an interface in the same network (point-to-point `/30` or smaller, or WAN-role networks) |
| Dashed line | An IPsec tunnel whose remote gateway is an interface IP of the other firewall. Both directions are drawn as one line |
| Dotted line | A VDOM link between two VDOMs on the same firewall |
| Stub | An IPsec tunnel to a gateway that isn't one of the drawn firewalls, or a dial-up tunnel |
| Cloud | No shared network or tunnel was found between two groups of firewalls. It could be WAN, internet or LAN; the app does not guess which |
| Peer firewall (lighter card) | A firewall you didn't pick that links to one you did. Only its linked ports are drawn |

### Live mode

Live keeps the topology from FortiManager's config and adds state on top:

| Drawn as | Meaning |
|---|---|
| Green dot on a port | The firewall reports link up |
| Red dot and red outline | The firewall reports link down |
| Grey dot | The port is admin down in config, or the firewall didn't report it |
| Green line | Every end of the link is up (for a tunnel: the firewall reports it up) |
| Red dashed line, "· down" | At least one end is down, or the tunnel is down |
| Line in its usual color | State unknown: an end wasn't reported or its firewall had no live data |
| Dial-up stub "· N connected" / "· no clients" | How many dial-up clients are connected now |
| **offline · config view** chip | FortiManager shows the firewall disconnected, so it wasn't asked; it's drawn from config |
| **no live data · config view** chip | The firewall didn't answer through FortiManager; it's drawn from config |
| **tunnels from config** chip | Ports are live, but the tunnel read failed |

A VLAN the firewall doesn't list on its own takes its parent's state. An
aggregate that isn't listed is up when any member is up. Loopbacks are up.

Live state is read when you press **Draw** and isn't refreshed or stored. Press
**Draw** again to read it again. CPU, memory and sessions stay on the Firewalls
tab.

Two firewalls that share a larger LAN subnet (bigger than `/30`, not WAN role) are
**not** joined by a line, because many sites reuse the same LAN ranges. The
warnings bar lists those cases so you can check them.

### Full details card

The side panel shows what the diagram already knows about a firewall (its
config). **Full details** opens a card that reads the rest for that one firewall,
through FortiManager, when you open it:

| Part | What it shows | Read from |
|---|---|---|
| Inventory | Model, firmware, serial, management IP, FortiManager sync state, installed policy packages, VDOMs (the management VDOM marked) | FortiManager (dvmdb, policy package scope) |
| Health | CPU and memory with a bar colored by the `CPU_WARN`/`CPU_CRIT` and `MEM_WARN`/`MEM_CRIT` thresholds, and the session count | The firewall, `monitor/system/resource/usage` |
| High availability | Mode and each member's role, priority, serial and whether FortiManager sees it up | FortiManager (dvmdb) |
| Ports and tunnels | Ports up; addressed ports with no link, by name; how many unaddressed ports have no link; IPsec tunnels up and down, and dial-up clients connected | The firewall, `monitor/system/interface` and `monitor/vpn/ipsec` |
| Routing | IPv4 route count, BGP and OSPF neighbors up of total, with the addresses of those that aren't up | The firewall, `monitor/router/ipv4`, `bgp/neighbors`, `ospf/neighbors` |
| License | FortiCare status and expiry, and each FortiGuard subscription FortiOS reports | The firewall, `monitor/license/status` (retried under the management VDOM when that isn't root) |

- The card works for peer firewalls too.
- It is read when it opens and kept until you press **Draw** again or change
  ADOM. **Refresh** reads it again. Nothing is stored on the server.
- A firewall FortiManager shows as disconnected isn't asked, so its card opens at
  once with FortiManager's inventory, HA members and packages, and says so.
- A part that couldn't be read says **not read**, never zero, and a line at the
  top lists what couldn't be read (for example when the API token's admin profile
  doesn't allow a monitor call).
- **Hide IPs** masks the management IP and neighbor addresses on the card too, and
  the handling footer sits under it.
- Anyone with the Network Diagram tab can open the card; it shows a subset of
  what the Firewalls tab's device window shows.

### Export

After you draw, **Export** offers three formats. Each covers the whole diagram,
whatever the zoom, and is built in your browser from what is on screen.

| Format | What you get |
|---|---|
| **Download HTML** | One self-contained `.html` file named `network-diagram-<ADOM>-<yyyymmdd-hhmm>.html`. It opens in any browser without the app or a network connection, with zoom (wheel, **+**, **−**), pan (drag) and **Fit**. It holds the header (ADOM, firewalls, config or live, when it was read, who exported it and when), the drawing, the legend and the handling footer |
| **Save as PDF** | Opens the browser's print dialog on a print layout; choose **Save as PDF** as the destination. Browsers save PDFs through that dialog |
| **Print** | The same print layout: landscape, with the header and the footer on every page. A wide diagram is split into pages of three firewall columns, all at the same scale; a link that crosses a page edge is cut there |

The export always uses the light theme so it prints on white. Highlighting from a
click is left out. With **Hide IPs** on, every IPv4 address in the finished file or
print is replaced with `x.x.x.x`, including the ADOM and footer text, and the
header says that addresses are hidden.

Every export writes a line to the server log and to **Admin → Application Logs**
with who exported, the ADOM, the firewalls, the format, config or live, and
whether IPs were hidden. Application Logs is an in-memory buffer that a restart
clears, so keep the server log if you need a lasting record. Nothing else is
stored. The exported file itself stays on the user's computer, so
handle it as BCSI unless IPs were hidden and nothing else in it is sensitive.

## Where the data comes from

- **Interfaces, VLANs, aggregates:** FortiManager's device database
  (`/pm/config/device/<firewall>/global/system/interface`). This works even when a
  firewall is offline. If that read fails, the app falls back to asking the firewall
  through FortiManager's proxy and marks the card **read from device**.
- **IPsec tunnels:** `/pm/config/device/<firewall>/vdom/<vdom>/vpn/ipsec/phase1-interface`.
- **SD-WAN zones:** `/pm/config/device/<firewall>/vdom/<vdom>/system/sdwan`.
- **Peers:** the other firewalls in the same ADOM are scanned for matching networks
  and tunnel gateways, up to 60 of them per drawing.

- **Live link state (Live only):** the FortiGate monitor API through FortiManager's
  proxy, `/api/v2/monitor/system/interface?vdom=*` (with VLANs and aggregates).
- **Live tunnel state (Live only):** `/api/v2/monitor/vpn/ipsec?vdom=*`. A tunnel
  is up when any of its phase 2 selectors is up; dial-up clients are counted
  under their server tunnel.
- Firewalls FortiManager shows as disconnected (`conn_status` other than 1) are not
  asked in Live mode.

What FortiManager holds can differ from what is running on the firewall. An
out-of-sync firewall gets the **config may differ from device** chip and a warning.

Run **Admin → API Self-Test** after a FortiManager upgrade or a token change: the
check **Device interfaces (FMG device database)** shows whether this read works on
your FortiManager.

## Handling the diagram (NERC CIP)

A diagram shows network addressing. Every drawing carries a footer, on the page and
inside the SVG, that defaults to:

> CONFIDENTIAL · BCSI · This diagram shows network addressing. Handle under your
> CIP-011 information protection program.

The footer also goes into every export: twice in the HTML file (under the header
and fixed at the bottom of the window) and on every printed or PDF page. Set
`NETWORK_DIAGRAM_FOOTER` in `.env` to use your own wording. Use **Hide IPs** before
sharing a screenshot or an export outside the people who may see BCSI.

## Permissions

The tab key is `network_diagram`. Give it to a group in **Admin → Groups**. Admins
always have it. ADOM access follows the group's allowed ADOMs, as on every other tab.

## API

| Method | Path | Description |
|---|---|---|
| GET | `/api/diagram/adoms` | ADOMs the user may draw (FortiManager `Forti*` ADOMs left out) |
| GET | `/api/diagram/adoms/<adom>/devices` | Picker rows: name, model, version, HA, VDOMs, in sync |
| POST | `/api/diagram/adoms/<adom>/export-log` | Body `{"format": "html"\|"pdf"\|"print", "devices": [names], "mode": "config"\|"live", "hide_ips": bool}`. Writes a log line and returns 204; changes nothing else |
| GET | `/api/diagram/adoms/<adom>/devices/<name>/details` | One firewall's details card: `model`, `firmware`, `serial`, `mgmt_ip`, `in_sync`, `vdoms`, `policy_packages`, `ha` (`mode`, `members`), `health` (`cpu`, `mem`, `sessions`, `status`), `interfaces`, `ipsec`, `routing` (`ipv4_routes`, `bgp`, `ospf`), `license`, `online` and `unread` (parts that couldn't be read). A part that wasn't read is `null`. 404 when the firewall isn't in the ADOM |
| POST | `/api/diagram/adoms/<adom>/build` | Body `{"devices": [names], "mode": "config" \| "live"}`. Returns the graph: firewalls, links, stubs, clouds, warnings. In live mode each firewall has `live.state` (`ok`, `partial`, `offline`, `unreachable`), each port `live` (`up`, `down`, `admin-down` or null), each link and stub `status` (`up`, `down`, `idle` for a dial-up with no clients, or null) |

## Demo mode

Demo mode adds three firewalls to `Ent-1` for this tab (see
[demo-mode.md](demo-mode.md)). Pick `FW-DAL-CORE` and `FW-BRANCH-07` to see a peer
(`FW-MSP-EDGE`), a `/30` link, an IPsec tunnel, a dial-up stub, VLANs, a VDOM link,
an SD-WAN zone and a cloud. In **Live**, the `/30` between `FW-DAL-CORE` and
`FW-MSP-EDGE` is down (`FW-MSP-EDGE port1` reports no link), `FW-BRANCH-07 wan2`
is down, the `to-partner` tunnel is down, the `to-msp` tunnel is up and two
dial-up clients are connected. The seed's `live_down`, `tunnels_down` and
`dialup_clients` fields set this.

The **Full details** card for these three firewalls reads the seed's `usage`
(CPU, memory, sessions), `bgp` and `ospf` fields: `FW-MSP-EDGE` runs above the
CPU warning threshold, and its BGP neighbor over the down `/30` is not up.
Every other demo firewall answers steady made-up CPU, memory and session figures.

## For contributors

- `app/network_diagram.py` is the pure engine: it normalizes interfaces and IPsec
  phase 1 entries and builds the graph. No FortiManager calls; tests in
  `tests/test_network_diagram_engine.py` and `tests/test_network_diagram_peers.py`.
- `app/network_diagram_data.py` reads FortiManager in a thread pool (8 workers),
  falls back to the proxy, and calls the engine. `collect_live` builds the config
  graph, then reads live state for every drawn firewall and calls
  `network_diagram.apply_live`.
- `network_diagram.apply_live(graph, live)` and `tunnel_states(rows)` are pure;
  tests in `tests/test_network_diagram_live.py`.
- `FMGClient.get_device_link_status` and `get_device_ipsec_status` raise `FMGError`
  when the firewall can't be asked, so "link down" is never confused with "no
  answer".
- `FMGClient.get_device_db_interfaces`, `get_device_db_ipsec_phase1` and
  `get_device_db_sdwan_members` read the device database with `verbose: 1` so enum
  fields come back as names.
- `app/network_diagram_details.py` reads the details card: `collect(adom, name,
  devices)` reads the packages from FortiManager and, unless the firewall is
  offline, the monitor resources in a small thread pool (4 workers, one client
  each); `build_card` and the `*_summary` helpers are pure. A failed read goes in
  `unread` and its part is `null`. Tests in `tests/test_network_diagram_details.py`.
- `FMGClient.get_device_monitor_strict` / `get_device_monitor_list` read one
  monitor resource through the proxy and raise `FMGError` on any refusal.
- `app/routes/network_diagram_routes.py` has the page and the API routes.
- `app/static/js/network_diagram.js` draws plain SVG (no library); element IDs are
  prefixed `nd`, CSS classes `nd-`. Its export code clones the SVG, gathers the
  `:root` light variables and the `.nd-` style rules, and calls the builder.
- `app/static/js/network_diagram_export.js` builds the HTML file and the print
  document as strings (no DOM), so `tests/js/network_diagram_export.test.js` runs
  it under Node; `tests/test_network_diagram_export.py` runs those tests when
  Node is installed. Print goes through an off-screen `srcdoc` iframe, so no
  pop-up window is needed.
