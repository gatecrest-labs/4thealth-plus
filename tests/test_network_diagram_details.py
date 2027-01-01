"""Network Diagram details card: pure summaries, the FortiManager reads and the route."""

import os
import time
from unittest.mock import patch

import pytest

from app import network_diagram_details as nd
from app.config import Config
from app.fmg_client import FMGClient, FMGError

RECORD = {
    "name": "FW-A",
    "ip": "10.250.0.1",
    "sn": "FGT0001",
    "platform_str": "FortiGate-600F",
    "os_ver": 7,
    "mr": 4,
    "patch": 8,
    "conn_status": 1,
    "conf_status": 1,
    "ha_mode": 1,
    "mgt_vdom": "root",
    "desc": "Core",
    "vdom": [{"name": "root"}, {"name": "ot"}],
    "ha_slave": [
        {"name": "FW-A-1", "sn": "S1", "role": "master", "prio": 200, "status": 1},
        {"name": "FW-A-2", "sn": "S2", "role": "slave", "prio": 100, "status": 0},
    ],
}


# ── Pure helpers ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "payload, key, expected",
    [
        ({"cpu": [{"interval": "1-min", "current": 12}]}, "cpu", 12.0),
        ({"results": {"mem": [{"current": "61"}]}}, "mem", 61.0),
        ({"session": {"current": 900}}, "session", 900.0),
        ({"cpu": []}, "cpu", None),
        ({"cpu": [{"current": True}]}, "cpu", None),
        ({}, "cpu", None),
        (None, "cpu", None),
        ([], "cpu", None),
    ],
)
def test_usage_value(payload, key, expected):
    assert nd.usage_value(payload, key) == expected


def test_health_status_uses_the_thresholds(monkeypatch):
    monkeypatch.setattr(Config, "CPU_WARN", 70)
    monkeypatch.setattr(Config, "CPU_CRIT", 90)
    monkeypatch.setattr(Config, "MEM_WARN", 75)
    monkeypatch.setattr(Config, "MEM_CRIT", 90)
    assert nd.health_status(None, None) == "unknown"
    assert nd.health_status(10, 20) == "green"
    assert nd.health_status(75, None) == "yellow"
    assert nd.health_status(None, 95) == "red"


def test_link_summary_names_addressed_ports_down_and_counts_unused():
    payload = [
        {
            "vdom": "root",
            "results": {
                "wan1": {"name": "wan1", "ip": "203.0.113.2", "link": True},
                "wan2": {"name": "wan2", "ip": "100.64.0.2", "link": False},
                "port9": {"name": "port9", "ip": "0.0.0.0", "link": False},
                "ssl.root": {"name": "ssl.root"},  # no link field: not a port
            },
        },
        {
            "vdom": "ot",
            "results": {
                # Same port listed under another VDOM as up: down wins.
                "wan2": {"name": "wan2", "ip": "100.64.0.2", "link": True},
                "port8": {"name": "port8", "ip": "172.16.0.1", "link": True},
            },
        },
    ]
    assert nd.link_summary(payload) == {
        "up": 2,
        "down": 1,
        "down_names": ["wan2"],
        "unused_down": 1,
    }
    assert nd.link_summary(None) is None
    assert nd.link_summary({"port1": {"name": "port1", "link": True}})["up"] == 1


def test_link_summary_caps_the_names(monkeypatch):
    monkeypatch.setattr(nd, "MAX_DOWN_NAMES", 2)
    rows = {
        f"p{k}": {"name": f"p{k}", "ip": f"10.0.{k}.1", "link": False} for k in range(5)
    }
    out = nd.link_summary(rows)
    assert out["down"] == 5
    assert out["down_names"] == ["p0", "p1"]


def test_ipsec_summary_counts_dialup_clients_under_their_server():
    rows = [
        {"name": "to-msp", "proxyid": [{"status": "up"}]},
        {"name": "to-partner", "proxyid": [{"status": "down"}]},
        {"name": "users_0", "parent": "users", "proxyid": [{"status": "up"}]},
        {"name": "users_1", "parent": "users", "proxyid": [{"status": "up"}]},
    ]
    assert nd.ipsec_summary(rows) == {
        "up": 1,
        "down": 1,
        "down_names": ["to-partner"],
        "dialup_clients": 2,
    }
    assert nd.ipsec_summary(None) is None
    assert nd.ipsec_summary([])["up"] == 0


def test_neighbor_summary():
    bgp = [
        {"neighbor_ip": "192.0.2.2", "state": "Established"},
        {"neighbor_ip": "192.0.2.6", "state": "Active"},
        "junk",
    ]
    assert nd.neighbor_summary(bgp, ("established",)) == {
        "up": 1,
        "total": 2,
        "down": ["192.0.2.6"],
    }
    ospf = [{"neighbor_ip": "10.0.0.2", "state": "Full/DR"}]
    assert nd.neighbor_summary(ospf, ("full",))["up"] == 1
    assert nd.neighbor_summary(None, ("full",)) is None


def test_ha_members_come_from_dvmdb():
    assert nd.ha_members(RECORD) == [
        {
            "name": "FW-A-1",
            "serial": "S1",
            "role": "primary",
            "priority": 200,
            "up": True,
        },
        {
            "name": "FW-A-2",
            "serial": "S2",
            "role": "secondary",
            "priority": 100,
            "up": False,
        },
    ]
    assert nd.ha_members({}) == []


def test_build_card_from_full_reads():
    reads = {
        "cpu": {"cpu": [{"current": 34}]},
        "mem": {"mem": [{"current": 61}]},
        "session": {"session": [{"current": 1200}]},
        "links": {"wan1": {"name": "wan1", "ip": "1.1.1.1", "link": True}},
        "ipsec": [],
        "routes": [{"ip_mask": "0.0.0.0/0"}, {"ip_mask": "10.0.0.0/24"}],
        "bgp": [],
        "ospf": [],
        "license": {
            "forticare": {
                "support": {"enhanced": {"status": "licensed", "expires": 4102444800}}
            }
        },
    }
    card = nd.build_card(
        "Ent-1", RECORD, [{"name": "Pkg-1", "vdom": "root"}], reads, [], "t"
    )
    assert card["name"] == "FW-A"
    assert card["firmware"] == "v7.4.8"
    assert card["model"] == "FortiGate-600F"
    assert card["serial"] == "FGT0001"
    assert card["mgmt_ip"] == "10.250.0.1"
    assert card["in_sync"] is True
    assert card["vdoms"] == ["root", "ot"]
    assert card["ha"]["mode"] == "a-p"
    assert card["policy_packages"] == [{"name": "Pkg-1", "vdom": "root"}]
    assert card["health"]["cpu"] == 34.0
    assert card["health"]["sessions"] == 1200
    assert card["health"]["status"] == "green"
    assert card["routing"]["ipv4_routes"] == 2
    assert card["routing"]["bgp"] == {"up": 0, "total": 0, "down": []}
    assert card["license"]["status"] == "licensed"
    assert card["unread"] == []


def test_build_card_says_not_read_rather_than_zero():
    card = nd.build_card("Ent-1", RECORD, [], {}, ["cpu", "bgp", "license"], "t")
    assert card["health"]["cpu"] is None
    assert card["health"]["status"] == "unknown"
    assert card["health"]["cpu_level"] is None
    assert card["interfaces"] is None
    assert card["routing"]["ipv4_routes"] is None
    assert card["routing"]["bgp"] is None
    assert card["license"] is None
    assert card["unread"] == ["CPU", "BGP neighbors", "License"]


def test_build_card_for_an_offline_firewall():
    card = nd.build_card("Ent-1", {**RECORD, "conn_status": 2}, [], {}, [], "t")
    assert card["online"] is False
    assert card["health"]["status"] == "offline"


# ── FortiManager reads ───────────────────────────────────────────────────────


class FakeClient:
    """One FMGClient stand-in shared by every ``_make_client()`` call."""

    def __init__(self, fail=(), packages=None):
        self.fail = set(fail)
        self.calls = []
        self.packages = (
            packages if packages is not None else [{"name": "P", "vdom": "root"}]
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def get_device_policy_package(self, adom, name):
        return self.packages

    def _answer(self, resource):
        self.calls.append(resource)
        for key in self.fail:
            if key in resource:
                raise FMGError("refused", code=-11)
        if "resource=cpu" in resource:
            return {"cpu": [{"current": 20}]}
        if "resource=mem" in resource:
            return {"mem": [{"current": 30}]}
        if "resource=session" in resource:
            return {"session": [{"current": 40}]}
        if "system/interface" in resource:
            return {"port1": {"name": "port1", "ip": "10.0.0.1", "link": True}}
        if "license" in resource:
            if "vdom=" in resource:
                return {"forticare": {}}
            return {}
        return []

    def get_device_monitor_strict(self, adom, name, resource):
        return self._answer(resource)

    def get_device_monitor_list(self, adom, name, resource):
        return self._answer(resource)

    def get_device_ipsec_status(self, adom, name):
        return self._answer("/api/v2/monitor/vpn/ipsec?vdom=*")


def test_collect_reads_everything_for_an_online_firewall():
    fake = FakeClient()
    with patch.object(nd, "_make_client", return_value=fake):
        card = nd.collect("Ent-1", "FW-A", [RECORD])
    assert card["health"] == {
        "cpu": 20.0,
        "mem": 30.0,
        "sessions": 40,
        "status": "green",
        "cpu_level": "green",
        "mem_level": "green",
    }
    assert card["interfaces"]["up"] == 1
    assert card["policy_packages"] == [{"name": "P", "vdom": "root"}]
    assert card["unread"] == []
    assert any(FMGClient.LINK_STATUS_RESOURCE == c for c in fake.calls)


def test_collect_lists_failed_reads():
    fake = FakeClient(fail=("resource=cpu", "bgp"))
    with patch.object(nd, "_make_client", return_value=fake):
        card = nd.collect("Ent-1", "FW-A", [RECORD])
    assert card["unread"] == ["CPU", "BGP neighbors"]
    assert card["health"]["cpu"] is None
    assert card["health"]["mem"] == 30.0


def test_collect_does_not_ask_an_offline_firewall():
    fake = FakeClient()
    with patch.object(nd, "_make_client", return_value=fake):
        card = nd.collect("Ent-1", "FW-A", [{**RECORD, "conn_status": 0}])
    assert fake.calls == []
    assert card["online"] is False
    assert card["policy_packages"] == [{"name": "P", "vdom": "root"}]


def test_collect_retries_the_license_under_the_management_vdom():
    fake = FakeClient()
    record = {**RECORD, "mgt_vdom": '"mgmt"'}
    with patch.object(nd, "_make_client", return_value=fake):
        card = nd.collect("Ent-1", "FW-A", [record])
    assert "/api/v2/monitor/license/status?vdom=mgmt" in fake.calls
    assert card["license"] is not None


def test_collect_raises_for_an_unknown_firewall():
    with pytest.raises(nd.UnknownFirewall):
        nd.collect("Ent-1", "FW-Z", [RECORD])


def test_fmg_client_monitor_strict_raises_on_refusal():
    c = FMGClient.__new__(FMGClient)
    with (
        patch.object(
            c, "_proxy", return_value={"rpc_code": 0, "http_status": 403, "payload": {}}
        ),
        pytest.raises(FMGError),
    ):
        c.get_device_monitor_strict("A", "F", "/api/v2/monitor/x")
    with (
        patch.object(
            c,
            "_proxy",
            return_value={
                "http_status": 502,
                "payload": {},
                "proxy_error": {"code": -20055},
            },
        ),
        pytest.raises(FMGError),
    ):
        c.get_device_monitor_strict("A", "F", "/api/v2/monitor/x")
    with patch.object(
        c,
        "_proxy",
        return_value={"rpc_code": 0, "http_status": 200, "payload": {"a": 1}},
    ):
        assert c.get_device_monitor_strict("A", "F", "/api/v2/monitor/x") == {"a": 1}


# ── Route ────────────────────────────────────────────────────────────────────

URL = "/api/diagram/adoms/Ent-1/devices/FW-A/details"
_TEST_USERS = {
    "admin": {"password_hash": "$2b$12$placeholder", "role": "admin"},
    "viewer1": {"password_hash": "$2b$12$placeholder", "role": "viewer"},
}


@pytest.fixture
def client():
    os.environ.setdefault("SECRET_KEY", "test-secret")
    os.environ.setdefault("FMG_PRIMARY_HOST", "127.0.0.1")
    from app import create_app

    app = create_app()
    with (
        app.test_client() as c,
        patch("app.auth._load_users", return_value=_TEST_USERS),
    ):
        with c.session_transaction() as sess:
            sess["user"] = "admin"
            sess["role"] = "admin"
            sess["_csrf_token"] = "test-csrf"
            sess["login_at"] = int(time.time())
        yield c


class FakeInventory:
    def __init__(self, exc=None):
        self.exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _inventory(devices=None, exc=None):
    def devices_of(_client, _adom):
        if exc:
            raise exc
        return devices if devices is not None else [RECORD]

    return devices_of


def test_route_returns_the_card(client):
    with (
        patch(
            "app.routes.network_diagram_routes.make_client",
            return_value=FakeInventory(),
        ),
        patch("app.inventory.devices", side_effect=_inventory()),
        patch.object(nd, "_make_client", return_value=FakeClient()),
    ):
        resp = client.get(URL)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["name"] == "FW-A"
    assert body["health"]["cpu"] == 20.0


def test_route_404_for_a_firewall_not_in_the_adom(client):
    with (
        patch(
            "app.routes.network_diagram_routes.make_client",
            return_value=FakeInventory(),
        ),
        patch("app.inventory.devices", side_effect=_inventory(devices=[])),
    ):
        resp = client.get(URL)
    assert resp.status_code == 404
    assert "Not a firewall" in resp.get_json()["error"]


def test_route_rejects_an_overlong_name(client):
    resp = client.get(f"/api/diagram/adoms/Ent-1/devices/{'x' * 81}/details")
    assert resp.status_code == 400


def test_route_hides_fortimanager_error_detail(client):
    with (
        patch(
            "app.routes.network_diagram_routes.make_client",
            return_value=FakeInventory(),
        ),
        patch(
            "app.inventory.devices",
            side_effect=_inventory(exc=FMGError("secret internal detail", code=-11)),
        ),
    ):
        resp = client.get(URL)
    assert resp.status_code >= 400
    assert "secret internal detail" not in resp.get_data(as_text=True)


def test_route_needs_the_tab(client):
    with client.session_transaction() as sess:
        sess["user"] = "viewer1"
        sess["role"] = "viewer"
        sess["allowed_tabs"] = ["dashboard"]
    assert client.get(URL).status_code == 403


def test_route_checks_adom_access(client):
    with client.session_transaction() as sess:
        sess["user"] = "viewer1"
        sess["role"] = "viewer"
        sess["allowed_tabs"] = ["network_diagram"]
    with (
        patch("app.groups.get_allowed_adoms", return_value={"Ent-2"}),
        patch("app.groups.get_allowed_tabs", return_value={"network_diagram"}),
    ):
        assert client.get(URL).status_code == 403


def test_page_has_the_card_dialog(client):
    body = client.get("/network-diagram").get_data(as_text=True)
    assert 'id="ndCardModal"' in body
    assert 'id="ndCardRefresh"' in body
    # The handling footer is on the card too.
    assert body.count("CIP-011") >= 2
