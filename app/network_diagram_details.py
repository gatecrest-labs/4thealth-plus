"""Network Diagram details card: one firewall's health, HA, license and policy package.

Opened by clicking a firewall on the Network Diagram tab and pressing
**Full details**. The diagram itself only carries config (interfaces, tunnels,
HA mode); this module reads the rest for one firewall, on demand:

* from FortiManager: the dvmdb record (model, firmware, serial, management IP,
  HA members as FortiManager sees them, sync state) and the policy packages
  installed on it;
* from the FortiGate through FortiManager's proxy, when FortiManager shows it
  connected: CPU, memory and session count, link state, IPsec tunnel state,
  the IPv4 route count, BGP and OSPF neighbors and the license/FortiGuard
  status.

A firewall FortiManager shows as disconnected is not asked (each proxy call
would only time out). A read that fails is listed in ``unread`` and its part of
the card says "not read", never zero. Nothing is cached and every call is a
read. ``build_card`` is pure so it can be tested without FortiManager.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from app import network_diagram
from app.config import Config
from app.fmg_client import FMGClient, normalize_sync_status
from app.fmg_helpers import format_fortios_version
from app.license_status import parse_license_payload

logger = logging.getLogger(__name__)

WORKERS = 4
# Names listed under "down" on the card; the rest are counted.
MAX_DOWN_NAMES = 8

# (key, label shown when the read fails, resource)
_LICENSE = "/api/v2/monitor/license/status"
_USAGE = "/api/v2/monitor/system/resource/usage?resource={}&interval=1-min&vdom=root"
READS = (
    ("cpu", "CPU", _USAGE.format("cpu")),
    ("mem", "Memory", _USAGE.format("mem")),
    ("session", "Sessions", _USAGE.format("session")),
    ("links", "Link state", FMGClient.LINK_STATUS_RESOURCE),
    ("ipsec", "IPsec tunnels", None),  # FMGClient.get_device_ipsec_status
    ("routes", "IPv4 routes", "/api/v2/monitor/router/ipv4?vdom=*"),
    ("bgp", "BGP neighbors", "/api/v2/monitor/router/bgp/neighbors?vdom=*"),
    ("ospf", "OSPF neighbors", "/api/v2/monitor/router/ospf/neighbors?vdom=*"),
    ("license", "License", _LICENSE),
)
_LABELS = {key: label for key, label, _ in READS}
_LIST_READS = ("routes", "bgp", "ospf")

_HA_ROLES = {"master": "primary", "primary": "primary", "slave": "secondary"}


class UnknownFirewall(LookupError):
    """The name is not a firewall in this ADOM."""


def _make_client():
    from app.fmg_helpers import make_client

    return make_client()


# ── Pure helpers ─────────────────────────────────────────────────────────────


def usage_value(payload, key: str) -> float | None:
    """Current value from a ``resource/usage`` answer, or None if it has none.

    FortiOS answers ``{"cpu": [{"interval": "1-min", "current": 12, ...}]}``;
    some builds wrap it in ``results``.
    """
    if not isinstance(payload, dict):
        return None
    bucket = payload.get(key)
    if bucket is None and isinstance(payload.get("results"), dict):
        bucket = payload["results"].get(key)
    if isinstance(bucket, list) and bucket and isinstance(bucket[0], dict):
        value = bucket[0].get("current")
    elif isinstance(bucket, dict):
        value = bucket.get("current")
    else:
        value = bucket
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def health_status(cpu: float | None, mem: float | None) -> str:
    """green / yellow / red from the CPU_* and MEM_* thresholds; unknown if unread."""
    if cpu is None and mem is None:
        return "unknown"
    c = cpu if cpu is not None else 0.0
    m = mem if mem is not None else 0.0
    if c >= Config.CPU_CRIT or m >= Config.MEM_CRIT:
        return "red"
    if c >= Config.CPU_WARN or m >= Config.MEM_WARN:
        return "yellow"
    return "green"


def _down_summary(states: dict[str, bool]) -> dict:
    down = sorted(n for n, up in states.items() if not up)
    return {
        "up": sum(1 for up in states.values() if up),
        "down": len(down),
        "down_names": down[:MAX_DOWN_NAMES],
    }


def _link_rows(payload) -> list[dict]:
    """``monitor/system/interface`` answer (one VDOM or ``vdom=*``) -> rows."""
    if isinstance(payload, dict):
        chunks = [payload]
    elif isinstance(payload, list):
        chunks = [i.get("results") for i in payload if isinstance(i, dict)]
    else:
        return []
    rows: dict[str, dict] = {}
    for chunk in chunks:
        values = chunk.values() if isinstance(chunk, dict) else chunk or []
        for row in values:
            if isinstance(row, dict) and isinstance(row.get("link"), bool):
                name = str(row.get("name") or row.get("id") or "")
                # One port can be listed under several VDOMs; down wins.
                if name and (name not in rows or not row["link"]):
                    rows[name] = row
    return list(rows.values())


def link_summary(payload) -> dict | None:
    """Link state -> ports up, addressed ports down (named) and unused ports down.

    A port with no address and no link is usually just not cabled, so it is
    counted apart and not named.
    """
    if payload is None:
        return None
    up = 0
    down: list[str] = []
    unused = 0
    for row in _link_rows(payload):
        if row["link"]:
            up += 1
        elif str(row.get("ip") or "0.0.0.0") not in ("0.0.0.0", ""):
            down.append(str(row.get("name") or row.get("id")))
        else:
            unused += 1
    down.sort()
    return {
        "up": up,
        "down": len(down),
        "down_names": down[:MAX_DOWN_NAMES],
        "unused_down": unused,
    }


def ipsec_summary(rows: list | None) -> dict | None:
    """``monitor/vpn/ipsec`` rows -> tunnels up/down and dial-up clients connected."""
    if rows is None:
        return None
    states, children = network_diagram.tunnel_states(rows)
    out = _down_summary({name: s == "up" for name, s in states.items()})
    out["dialup_clients"] = sum(children.values())
    return out


def neighbor_summary(rows: list | None, up_states: tuple[str, ...]) -> dict | None:
    """BGP or OSPF neighbor rows -> ``{"up", "total", "down": [addresses]}``."""
    if rows is None:
        return None
    total = 0
    up = 0
    down = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        total += 1
        state = str(row.get("state") or "").lower()
        if any(state.startswith(s) for s in up_states):
            up += 1
        else:
            addr = str(row.get("neighbor_ip") or row.get("neighbor") or "")
            if addr:
                down.append(addr)
    return {"up": up, "total": total, "down": down[:MAX_DOWN_NAMES]}


def ha_members(record: dict) -> list[dict]:
    """HA members from the dvmdb record (``ha_slave``), as FortiManager sees them."""
    out = []
    for m in record.get("ha_slave") or []:
        if not isinstance(m, dict) or not m.get("name"):
            continue
        role = str(m.get("role") or "").lower()
        status = m.get("status")
        out.append(
            {
                "name": str(m["name"]),
                "serial": str(m.get("sn") or ""),
                "role": _HA_ROLES.get(role, role),
                "priority": m.get("prio"),
                "up": (status == 1) if isinstance(status, int) else None,
            }
        )
    return out


def _online(record: dict) -> bool | None:
    status = record.get("conn_status", record.get("connection_status"))
    try:
        return int(status) == 1
    except (TypeError, ValueError):
        return None


def _in_sync(record: dict) -> bool | None:
    status = normalize_sync_status([record])[0].get("conf_status")
    if status == "insync":
        return True
    if status in ("outofsync", "modified"):
        return False
    return None


def _vdoms(record: dict) -> list[str]:
    names = []
    for v in record.get("vdom") or []:
        name = v.get("name") if isinstance(v, dict) else v
        if name:
            names.append(str(name))
    return names or ["root"]


def build_card(
    adom: str,
    record: dict,
    packages: list[dict] | None,
    reads: dict,
    errors: list[str],
    read_at: str,
) -> dict:
    """The card from the dvmdb record, the packages and the proxy answers.

    ``reads`` maps a key of ``READS`` to its answer; a key that is missing was
    not read (the firewall is offline) or failed (its key is in ``errors``).
    """
    online = _online(record)
    mgmt = record.get("mgt_vdom")
    mgmt = mgmt[0] if isinstance(mgmt, list) and mgmt else mgmt
    cpu = usage_value(reads.get("cpu"), "cpu")
    mem = usage_value(reads.get("mem"), "mem")
    sessions = usage_value(reads.get("session"), "session")
    routes = reads.get("routes")
    lic = reads.get("license")
    return {
        "name": str(record.get("name") or ""),
        "adom": adom,
        "read_at": read_at,
        "online": online,
        "description": str(record.get("desc") or "").strip(),
        "model": str(record.get("platform_str") or record.get("platform") or ""),
        "firmware": format_fortios_version(record, unknown=""),
        "serial": str(record.get("sn") or record.get("serial") or ""),
        "mgmt_ip": str(record.get("ip") or record.get("mgmt_ip") or ""),
        "in_sync": _in_sync(record),
        "vdoms": _vdoms(record),
        "mgmt_vdom": str(mgmt or "root"),
        "ha": {"mode": network_diagram.ha_mode(record), "members": ha_members(record)},
        "policy_packages": [
            {"name": str(p.get("name") or ""), "vdom": str(p.get("vdom") or "")}
            for p in packages or []
            if isinstance(p, dict) and p.get("name")
        ],
        "health": {
            "cpu": cpu,
            "mem": mem,
            "sessions": int(sessions) if sessions is not None else None,
            "status": "offline" if online is False else health_status(cpu, mem),
            "cpu_level": health_status(cpu, None) if cpu is not None else None,
            "mem_level": health_status(None, mem) if mem is not None else None,
        },
        "interfaces": link_summary(reads.get("links")),
        "ipsec": ipsec_summary(reads.get("ipsec")),
        "routing": {
            "ipv4_routes": len(routes) if isinstance(routes, list) else None,
            "bgp": neighbor_summary(reads.get("bgp"), ("established",)),
            "ospf": neighbor_summary(reads.get("ospf"), ("full",)),
        },
        "license": parse_license_payload(lic)
        if isinstance(lic, dict) and lic
        else None,
        "unread": [_LABELS[k] for k in errors if k in _LABELS],
    }


# ── FortiManager reads ───────────────────────────────────────────────────────


def _read(adom: str, name: str, key: str, resource: str | None):
    with _make_client() as client:
        if key == "ipsec":
            return client.get_device_ipsec_status(adom, name)
        if key in _LIST_READS:
            return client.get_device_monitor_list(adom, name, resource)
        return client.get_device_monitor_strict(adom, name, resource)


def _read_device(adom: str, name: str, devices: list[dict]) -> dict:
    for d in devices:
        if isinstance(d, dict) and d.get("name") == name:
            return d
    raise UnknownFirewall(name)


def collect(adom: str, name: str, devices: list[dict]) -> dict:
    """Read one firewall's details card. ``devices`` is the ADOM's dvmdb list.

    Raises ``UnknownFirewall`` when ``name`` isn't in ``devices``.
    """
    record = _read_device(adom, name, devices)
    read_at = datetime.now(UTC).isoformat(timespec="seconds")
    with _make_client() as client:
        packages = client.get_device_policy_package(adom, name)
    reads: dict = {}
    errors: list[str] = []
    if _online(record) is not False:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = {
                key: pool.submit(_read, adom, name, key, resource)
                for key, _label, resource in READS
            }
            for key, fut in futures.items():
                try:
                    reads[key] = fut.result()
                except Exception as exc:
                    logger.info(
                        "Network Diagram details: %s read failed for %s: %s",
                        key,
                        name,
                        exc,
                    )
                    errors.append(key)
        mgmt = record.get("mgt_vdom")
        mgmt = str(
            (mgmt[0] if isinstance(mgmt, list) and mgmt else mgmt) or "root"
        ).strip('"')
        if not reads.get("license") and mgmt.lower() != "root":
            # Multi-VDOM firewalls whose management VDOM isn't root answer the
            # license only under that VDOM (as on the Firewalls tab).
            try:
                reads["license"] = _read(
                    adom, name, "license", f"{_LICENSE}?vdom={mgmt}"
                )
                if "license" in errors:
                    errors.remove("license")
            except Exception as exc:
                logger.info(
                    "Network Diagram details: license read failed for %s/%s: %s",
                    name,
                    mgmt,
                    exc,
                )
    return build_card(adom, record, packages, reads, errors, read_at)
