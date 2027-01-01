"""Synthetic FortiManager for demo mode (``DEMO_MODE=true``).

:class:`DemoFMG` is a drop-in for ``FMGClient._post`` (the same seam
:class:`app.synthetic_fmg.SyntheticFMG` and the fixture replay transport use),
so every real client method, cache and route runs unchanged against it.

It is a small, read-only :class:`~app.synthetic_fmg.SyntheticFMG` fleet: a few
ADOMs and a couple of dozen FortiGates, with VDOMs, HA members, policy packages
and objects, all derived from one seed so every page reload shows the same
estate. Names, serials and addresses are made up.

Read-only is enforced here, not only in the UI: any JSON-RPC method other than
``get`` (and the ``exec /sys/proxy/json`` read that FortiManager uses to reach a
FortiGate's REST API) is refused with FMG's "no permission" error and counted in
``refused``. Nothing in this module touches the network. Demo hosts end in
``.demo.invalid`` (a reserved TLD that never resolves) and :func:`is_demo_host`
is the check :class:`app.fmg_client.FMGClient` uses before it plugs this in.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import random
import re
import threading
from collections import Counter
from pathlib import Path

from app.synthetic_fmg import SyntheticFMG, _err, _ok

DEMO_HOST_SUFFIX = ".demo.invalid"

_NO_PERMISSION = -11
_PROXY_URL = "/sys/proxy/json"
# Proxy resources a demo may read: FortiOS REST GETs only.
_PROXY_READ_PREFIXES = ("/api/v2/monitor/", "/api/v2/cmdb/", "/api/v2/log/")
_GROUP_URL = re.compile(r"^/dvmdb/adom/([^/]+)/group$")
# FortiManager device database reads used by the Network Diagram (config mode).
_DEVICE_DB_URL = re.compile(
    r"^/pm/config/device/([^/]+)/(?:global/system/interface"
    r"|vdom/([^/]+)/(vpn/ipsec/phase1-interface|system/sdwan))$"
)
_DIAGRAM_SEED = Path(__file__).parent / "demo_data" / "network_diagram.json"
# The three LAN ports SyntheticFMG gives every FortiGate (port1..port3).
_PORTS = range(1, 4)


def is_demo_host(host: str) -> bool:
    """True if *host* is a demo-only FortiManager address."""
    return isinstance(host, str) and host.strip().lower().endswith(DEMO_HOST_SUFFIX)


def _is_read(body: dict) -> bool:
    method = str(body.get("method", "")).lower()
    if method == "get":
        return True
    if method != "exec":
        return False
    params = body.get("params") or [{}]
    first = params[0] if isinstance(params[0], dict) else {}
    if first.get("url") != _PROXY_URL:
        return False
    data = first.get("data") or {}
    action = str(data.get("action", "get")).lower()
    resource = str(data.get("resource", ""))
    return action == "get" and resource.startswith(_PROXY_READ_PREFIXES)


class DemoFMG(SyntheticFMG):
    """A small, read-only synthetic FortiManager for demo mode."""

    def __init__(self, seed: int = 2026):
        super().__init__(
            adoms=3,
            devices=24,
            multi_vdom_fraction=0.25,
            packages_per_adom=4,
            rules_per_package=40,
            seed=seed,
            address_objects=120,
            address_groups=20,
            service_objects=40,
            vip_objects=12,
        )
        self.refused: Counter[str] = Counter()
        self._refused_lock = threading.Lock()
        self._diagram: dict[str, dict] = {}
        self._load_diagram_fleet()

    def _load_diagram_fleet(self) -> None:
        """Add the Network Diagram demo firewalls (``demo_data/network_diagram.json``)."""
        seed = json.loads(_DIAGRAM_SEED.read_text(encoding="utf-8"))
        adom = seed["adom"]
        for entry in seed["devices"]:
            record = entry["record"]
            self._adoms.setdefault(adom, []).append(record)
            self._diagram[record["name"]] = entry

    def post(self, body: dict, timeout: int | None = None) -> dict:
        if not _is_read(body):
            params = body.get("params") or [{}]
            first = params[0] if isinstance(params[0], dict) else {}
            url = str(first.get("url", ""))
            with self._refused_lock:
                self.refused[f"{body.get('method', '')} {url}"] += 1
            return _err(
                body, url, _NO_PERMISSION, "Demo mode: FortiManager is read-only"
            )
        params = body.get("params") or [{}]
        first = params[0] if isinstance(params[0], dict) else {}
        url = str(first.get("url", ""))
        if str(body.get("method", "")).lower() == "get" and _GROUP_URL.match(url):
            # No device groups in the demo estate: an empty list, not an error.
            return _ok(body, url, [])
        match = _DEVICE_DB_URL.match(url)
        if str(body.get("method", "")).lower() == "get" and match:
            data = self._device_db(*match.groups())
            if data is None:
                return _err(body, url, -3, "Object does not exist")
            return _ok(body, url, copy.deepcopy(data))
        return super().post(body, timeout)

    def _device(self, name: str) -> dict | None:
        for devs in self._adoms.values():
            for dev in devs:
                if dev["name"] == name:
                    return dev
        return None

    def _device_db(self, device: str, vdom: str | None, table: str | None):
        """FMG device-database answers: the diagram fleet's config, port1..3 otherwise."""
        dev = self._device(device)
        if dev is None:
            return None
        vdoms = {v["name"] for v in dev["vdom"]}
        if vdom is not None and vdom not in vdoms:
            return None
        entry = self._diagram.get(device)
        if table is None:
            if entry is not None:
                return entry["interfaces"]
            return [
                {
                    "name": f"port{k}",
                    "type": "physical",
                    "vdom": ["root"],
                    "status": "up",
                    "ip": [f"10.0.{k}.1", "255.255.255.0"],
                    "allowaccess": ["ping", "https", "ssh"],
                }
                for k in _PORTS
            ]
        if table == "vpn/ipsec/phase1-interface":
            return (entry or {}).get("ipsec", {}).get(vdom, [])
        members = (entry or {}).get("sdwan", {}).get(vdom)
        if not members:
            return {"status": "disable", "members": []}
        return {
            "status": "enable",
            "members": [
                {"interface": [m["interface"]], "zone": [m["zone"]]} for m in members
            ],
        }

    # Extra FortiOS answers the demo pages read that SyntheticFMG leaves out.
    def _proxy_payload(self, adom: str, device: str, resource: str):
        path = resource.split("?")[0]
        all_vdoms = "vdom=*" in resource
        dev = next((d for d in self._adoms.get(adom, []) if d["name"] == device), None)
        entry = self._diagram.get(device) if dev is not None else None
        if entry is not None and path == "/api/v2/cmdb/system/interface":
            return _per_vdom_entries(dev, all_vdoms, _cmdb_interfaces(entry))
        if entry is not None and path == "/api/v2/monitor/system/interface":
            return self._per_vdom(dev, all_vdoms, lambda v: _link_status(entry, v))
        if entry is not None and path == "/api/v2/monitor/router/ipv4":
            return self._per_vdom(dev, all_vdoms, lambda v: _connected_routes(entry, v))
        if dev is not None and path == "/api/v2/monitor/router/ipv4":
            return self._per_vdom(dev, all_vdoms, _demo_routes)
        if dev is not None and path == "/api/v2/monitor/system/interface":
            return self._per_vdom(dev, all_vdoms, _demo_link_status)
        if entry is not None and path == "/api/v2/monitor/vpn/ipsec":
            return self._per_vdom(dev, all_vdoms, lambda v: _ipsec_status(entry, v))
        if dev is not None and path == "/api/v2/monitor/vpn/ipsec":
            return []
        if dev is not None and path == "/api/v2/monitor/system/resource/usage":
            return _usage(self.seed, device, entry, resource)
        if dev is not None and path in _NEIGHBOR_PATHS:
            key = _NEIGHBOR_PATHS[path]
            rows = (entry or {}).get(key, [])
            return self._per_vdom(
                dev,
                all_vdoms,
                lambda v: [r for r in rows if r.get("vdom", "root") == v],
            )
        return super()._proxy_payload(adom, device, resource)

    @staticmethod
    def _per_vdom(dev: dict, all_vdoms: bool, build):
        if not all_vdoms:
            return build("root")
        return [{"vdom": v["name"], "results": build(v["name"])} for v in dev["vdom"]]


_NEIGHBOR_PATHS = {
    "/api/v2/monitor/router/bgp/neighbors": "bgp",
    "/api/v2/monitor/router/ospf/neighbors": "ospf",
}
_USAGE_RANGES = {"cpu": (3, 55), "mem": (25, 70), "session": (800, 60000)}


def _usage(seed: int, device: str, entry: dict | None, resource: str) -> dict:
    """``resource/usage`` answer for cpu, mem or session: the diagram fleet's
    seed ``usage`` values, a steady made-up value for every other device."""
    query = resource.partition("?")[2]
    params = dict(p.partition("=")[::2] for p in query.split("&") if p)
    key = params.get("resource", "cpu")
    if key not in _USAGE_RANGES:
        return {}
    value = (entry or {}).get("usage", {}).get(key)
    if value is None:
        lo, hi = _USAGE_RANGES[key]
        value = random.Random(f"{seed}:usage:{device}:{key}").randint(lo, hi)
    return {key: [{"interval": "1-min", "current": value}]}


def _demo_routes(vdom: str) -> list[dict]:
    """Connected routes for port1..port3 plus a default route out of port1."""
    routes = [
        {
            "ip_version": 4,
            "type": "connect",
            "ip_mask": f"10.0.{k}.0/24",
            "distance": 0,
            "metric": 0,
            "gateway": "0.0.0.0",
            "interface": f"port{k}",
            "vdom": vdom,
        }
        for k in _PORTS
    ]
    routes.append(
        {
            "ip_version": 4,
            "type": "static",
            "ip_mask": "0.0.0.0/0",
            "distance": 10,
            "metric": 0,
            "gateway": "10.0.1.254",
            "interface": "port1",
            "vdom": vdom,
        }
    )
    return routes


def _demo_link_status(vdom: str) -> dict:
    """Live link state for port1..port3, keyed by name as FortiOS returns it."""
    return {
        f"port{k}": {
            "id": f"port{k}",
            "name": f"port{k}",
            "alias": "",
            "ip": f"10.0.{k}.1",
            "mask": 24,
            "link": True,
            "speed": 1000,
            "duplex": 1,
            "tx_packets": 0,
            "rx_packets": 0,
            "tx_bytes": 0,
            "rx_bytes": 0,
            "tx_errors": 0,
            "rx_errors": 0,
        }
        for k in _PORTS
    }


def _vdom_of(iface: dict) -> str:
    vdom = iface.get("vdom") or ["root"]
    return vdom[0] if isinstance(vdom, list) else str(vdom)


def _cmdb_interfaces(entry: dict) -> list[dict]:
    """The diagram fleet's interfaces as the FortiOS REST API shows them."""
    out = []
    for iface in entry["interfaces"]:
        row = {k: v for k, v in iface.items() if k not in ("vdom", "ip", "secondaryip")}
        row["vdom"] = _vdom_of(iface)
        row["ip"] = " ".join(iface.get("ip") or ["0.0.0.0", "0.0.0.0"])
        if isinstance(row.get("interface"), list):
            row["interface"] = row["interface"][0] if row["interface"] else ""
        if isinstance(row.get("allowaccess"), list):
            row["allowaccess"] = " ".join(row["allowaccess"])
        if isinstance(row.get("member"), list):
            row["member"] = [{"interface-name": m} for m in row["member"]]
        row["secondaryip"] = [
            {"id": s.get("id", n), "ip": " ".join(s.get("ip") or [])}
            for n, s in enumerate(iface.get("secondaryip") or [], start=1)
        ]
        out.append(row)
    return out


def _per_vdom_entries(dev: dict, all_vdoms: bool, rows: list[dict]):
    if not all_vdoms:
        return [r for r in rows if r["vdom"] == "root"]
    return [
        {"vdom": v["name"], "results": [r for r in rows if r["vdom"] == v["name"]]}
        for v in dev["vdom"]
    ]


def _addressed(entry: dict, vdom: str):
    for iface in entry["interfaces"]:
        if _vdom_of(iface) != vdom:
            continue
        ip = iface.get("ip") or []
        if len(ip) == 2 and ip[0] != "0.0.0.0":
            yield iface, ipaddress.IPv4Interface(f"{ip[0]}/{ip[1]}")


def _link_status(entry: dict, vdom: str) -> dict:
    out = {}
    for iface in entry["interfaces"]:
        if _vdom_of(iface) != vdom:
            continue
        ip = iface.get("ip") or ["0.0.0.0", "0.0.0.0"]
        addr = ipaddress.IPv4Interface(f"{ip[0]}/{ip[1]}")
        out[iface["name"]] = {
            "id": iface["name"],
            "name": iface["name"],
            "alias": iface.get("alias", ""),
            "ip": str(addr.ip),
            "mask": addr.network.prefixlen,
            "link": iface.get("status", "up") == "up"
            and iface["name"] not in entry.get("live_down", []),
            "speed": 1000,
            "duplex": 1,
            "tx_packets": 0,
            "rx_packets": 0,
            "tx_bytes": 0,
            "rx_bytes": 0,
            "tx_errors": 0,
            "rx_errors": 0,
        }
    return out


def _ipsec_status(entry: dict, vdom: str) -> list[dict]:
    """Synthetic ``monitor/vpn/ipsec`` rows: static tunnels up unless listed in
    ``tunnels_down``; each dial-up server gets ``dialup_clients`` child rows."""
    down = set(entry.get("tunnels_down", []))
    clients = entry.get("dialup_clients", {})
    rows = []
    for p1 in entry.get("ipsec", {}).get(vdom, []):
        name = p1["name"]
        if p1.get("type") == "dynamic":
            for k in range(int(clients.get(name, 0))):
                rows.append(
                    {
                        "name": f"{name}_{k}",
                        "parent": name,
                        "type": "dialup",
                        "vdom": vdom,
                        "proxyid": [{"p2name": name, "status": "up"}],
                    }
                )
            continue
        status = "down" if name in down else "up"
        rows.append(
            {
                "name": name,
                "type": "automatic",
                "vdom": vdom,
                "rgwy": p1.get("remote-gw", ""),
                "proxyid": [{"p2name": name, "status": status}],
            }
        )
    return rows


def _connected_routes(entry: dict, vdom: str) -> list[dict]:
    routes = []
    wan = None
    for iface, addr in _addressed(entry, vdom):
        routes.append(
            {
                "ip_version": 4,
                "type": "connect",
                "ip_mask": str(addr.network),
                "distance": 0,
                "metric": 0,
                "gateway": "0.0.0.0",
                "interface": iface["name"],
                "vdom": vdom,
            }
        )
        if wan is None and iface.get("role") == "wan" and addr.network.prefixlen < 31:
            wan = (iface["name"], addr)
    if wan is not None:
        name, addr = wan
        routes.append(
            {
                "ip_version": 4,
                "type": "static",
                "ip_mask": "0.0.0.0/0",
                "distance": 10,
                "metric": 0,
                "gateway": str(next(addr.network.hosts())),
                "interface": name,
                "vdom": vdom,
            }
        )
    return routes


_backend: DemoFMG | None = None
_backend_lock = threading.Lock()


def get_backend() -> DemoFMG:
    """The one demo FortiManager shared by every client in this process."""
    global _backend
    with _backend_lock:
        if _backend is None:
            _backend = DemoFMG()
        return _backend
