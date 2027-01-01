"""Demo mode (DEMO_MODE=true) guard rails.

Demo mode must never reach a real FortiManager, never send mail or copy files
off the box, never call an AI provider, and never change stored configuration.
These tests pin each of those promises.
"""

import functools
import json

import pytest

from app import demo, demo_fmg
from app.config import Config
from app.llm import get_provider as _real_get_provider  # before conftest patches it
from app.synthetic_fmg import SyntheticFMG


@pytest.fixture
def demo_on(monkeypatch):
    """Demo mode as app/config.py sets it when DEMO_MODE=true at import."""
    from app.config import DEMO_FMG_HOST

    monkeypatch.setattr(Config, "DEMO_MODE", True)
    monkeypatch.setattr(Config, "FMG_PRIMARY_HOST", DEMO_FMG_HOST)
    monkeypatch.setattr(Config, "FMG_USERNAME", "")
    monkeypatch.setattr(Config, "FMG_PASSWORD", "")
    monkeypatch.setattr(Config, "FMG_API_TOKEN", "demo-token")


@pytest.fixture
def demo_app(monkeypatch, tmp_path, demo_on):
    """A demo-mode app whose store redirects are undone after the test."""
    monkeypatch.setattr(
        demo,
        "activate",
        functools.partial(
            demo.activate, set_attr=monkeypatch.setattr, runtime_dir=tmp_path
        ),
    )
    monkeypatch.setattr(demo_fmg, "_backend", None)
    from app import create_app

    app = create_app(test_config={"TESTING": True})
    with app.app_context():
        yield app


def _sign_in(client, username="demo-admin"):
    client.get("/login")
    with client.session_transaction() as sess:
        token = sess["_csrf_token"]
    resp = client.post(
        "/login",
        data={
            "username": username,
            "password": demo.DEMO_PASSWORD,
            "csrf_token": token,
        },
    )
    assert resp.status_code == 302
    return token


def _rpc(method, url, data=None):
    params = {"url": url}
    if data is not None:
        params["data"] = data
    return {"id": 1, "method": method, "params": [params]}


def _proxy(resource, action="get"):
    return _rpc(
        "exec",
        "/sys/proxy/json",
        {"action": action, "resource": resource, "target": ["adom/Ent-1/device/x"]},
    )


# ── FMGClient seam ────────────────────────────────────────────────────────────


def test_client_refuses_a_real_host_in_demo_mode(demo_on):
    from app.fmg_client import FMGClient, FMGError

    with pytest.raises(FMGError, match="Demo mode"):
        FMGClient("fmg.example.com", token="t")


def test_client_uses_the_demo_backend_for_a_demo_host(demo_on, monkeypatch):
    from app.fmg_client import FMGClient

    monkeypatch.setattr(demo_fmg, "_backend", None)
    client = FMGClient("fmg.demo.invalid", token="t")
    assert client._post.__self__ is demo_fmg.get_backend()
    adoms = [a["name"] for a in client.get_adoms()]
    assert adoms[:3] == ["Ent-1", "Ent-2", "Ent-3"]


def test_demo_host_check():
    assert demo_fmg.is_demo_host("fmg.demo.invalid")
    assert demo_fmg.is_demo_host(" FMG.Demo.Invalid ")
    assert not demo_fmg.is_demo_host("fmg.demo.invalid.example.com")
    assert not demo_fmg.is_demo_host("10.0.0.1")
    assert not demo_fmg.is_demo_host(None)


# ── DemoFMG is read-only ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        _rpc("set", "/pm/config/adom/Ent-1/obj/firewall/address", {"name": "x"}),
        _rpc("add", "/dvmdb/adom/Ent-1/device"),
        _rpc("update", "/cli/global/system/admin/user/admin"),
        _rpc("delete", "/pm/config/adom/Ent-1/obj/firewall/address/x"),
        _rpc("exec", "/securityconsole/install/package"),
        _proxy("/api/v2/cmdb/system/interface", action="put"),
        _proxy("/api/v2/monitor/system/os/reboot", action="post"),
        _proxy("/api/v2/other/thing"),
    ],
)
def test_demo_fmg_refuses_writes(body):
    fmg = demo_fmg.DemoFMG()
    resp = fmg.post(body)
    status = resp["result"][0]["status"]
    assert status["code"] == -11
    assert "read-only" in status["message"]
    assert sum(fmg.refused.values()) == 1


def test_demo_fmg_answers_reads():
    fmg = demo_fmg.DemoFMG()
    resp = fmg.post(_rpc("get", "/dvmdb/adom"))
    assert resp["result"][0]["status"]["code"] == 0
    assert not fmg.refused


def test_demo_fmg_answers_routes_link_state_and_groups():
    fmg = demo_fmg.DemoFMG()
    device = fmg._adoms["Ent-1"][0]["name"]

    def proxy(resource):
        body = _rpc(
            "exec",
            "/sys/proxy/json",
            {
                "action": "get",
                "resource": resource,
                "target": [f"adom/Ent-1/device/{device}"],
            },
        )
        data = fmg.post(body)["result"][0]["data"][0]
        assert data["status"]["code"] == 0
        return data["response"]["results"]

    routes = proxy("/api/v2/monitor/router/ipv4?vdom=*")
    root = next(v for v in routes if v["vdom"] == "root")["results"]
    assert {r["ip_mask"] for r in root} >= {"10.0.1.0/24", "0.0.0.0/0"}
    assert isinstance(proxy("/api/v2/monitor/router/ipv4?vdom=root"), list)
    assert "port1" in proxy("/api/v2/monitor/system/interface?vdom=root")
    assert proxy("/api/v2/monitor/vpn/ipsec?vdom=root") == []

    groups = fmg.post(_rpc("get", "/dvmdb/adom/Ent-1/group"))
    assert groups["result"][0]["status"]["code"] == 0
    assert groups["result"][0]["data"] == []
    assert not fmg.unsupported


def test_demo_fmg_is_a_small_synthetic_fleet():
    fmg = demo_fmg.DemoFMG()
    assert isinstance(fmg, SyntheticFMG)
    devices = [d for adom in ("Ent-1", "Ent-2", "Ent-3") for d in fmg._adoms[adom]]
    # 24 synthetic firewalls plus the 3-firewall Network Diagram fleet in Ent-1.
    assert len(devices) == 27
    assert {"FW-DAL-CORE", "FW-MSP-EDGE", "FW-BRANCH-07"} <= {
        d["name"] for d in fmg._adoms["Ent-1"]
    }


def test_demo_fmg_answers_device_database_reads():
    fmg = demo_fmg.DemoFMG()
    resp = fmg.post(
        _rpc("get", "/pm/config/device/FW-DAL-CORE/global/system/interface")
    )
    assert resp["result"][0]["status"]["code"] == 0
    names = {i["name"] for i in resp["result"][0]["data"]}
    assert {"wan1", "lan-agg", "vlan110", "ot-link0", "port8"} <= names
    p1 = fmg.post(
        _rpc(
            "get",
            "/pm/config/device/FW-DAL-CORE/vdom/root/vpn/ipsec/phase1-interface",
        )
    )
    assert {t["name"] for t in p1["result"][0]["data"]} == {"to-msp", "remote-users"}
    # A synthetic firewall still answers, with its three LAN ports.
    other = fmg._adoms["Ent-1"][0]["name"]
    resp = fmg.post(_rpc("get", f"/pm/config/device/{other}/global/system/interface"))
    assert len(resp["result"][0]["data"]) == 3


# ── Seeds ────────────────────────────────────────────────────────────────────


def test_seed_infra_targets_are_demo_hosts_only():
    targets = json.loads((demo.DEMO_DATA_DIR / "infra_targets.json").read_text())
    assert targets
    assert all(demo_fmg.is_demo_host(t["host"]) for t in targets)


def test_seed_users_match_the_documented_accounts():
    import bcrypt

    users = json.loads((demo.DEMO_DATA_DIR / "users.json").read_text())
    assert {(u, users[u]["role"]) for u in users} == set(demo.DEMO_USERS)
    for record in users.values():
        assert bcrypt.checkpw(
            demo.DEMO_PASSWORD.encode(), record["password_hash"].encode()
        )


def test_seed_settings_keep_outbound_features_off():
    settings = json.loads((demo.DEMO_DATA_DIR / "app_settings.json").read_text())
    assert settings["external_api_enabled"] is False
    assert settings["ai_assist_enabled"] is False
    smtp = json.loads((demo.DEMO_DATA_DIR / "smtp_config.json").read_text())
    assert not smtp.get("enabled")
    log_source = json.loads((demo.DEMO_DATA_DIR / "log_source_config.json").read_text())
    assert not log_source.get("enabled")
    assert not log_source.get("token")


def test_activate_refuses_a_real_infra_target(monkeypatch, tmp_path):
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "infra_targets.json").write_text(
        json.dumps([{"label": "x", "host": "fmg.example.com"}])
    )
    monkeypatch.setattr(demo, "DEMO_DATA_DIR", seeds)
    with pytest.raises(RuntimeError, match="non-demo"):
        demo.activate(set_attr=monkeypatch.setattr, runtime_dir=tmp_path / "rt")


def test_activate_redirects_every_store(monkeypatch, tmp_path):
    import importlib

    demo.activate(set_attr=monkeypatch.setattr, runtime_dir=tmp_path)
    for module, attr, name in demo._SEEDED:
        assert getattr(importlib.import_module(module), attr) == (
            demo.DEMO_DATA_DIR / name
        )
    for module, attr, name in demo._RUNTIME:
        assert getattr(importlib.import_module(module), attr) == tmp_path / name


# ── Writes and outbound actions ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("method", "path", "endpoint", "blocked"),
    [
        ("PUT", "/admin/api/settings", "admin.api_settings", True),
        ("POST", "/admin/api/users", "admin.api_users", True),
        ("DELETE", "/api/zone/policy/1", None, True),
        ("POST", "/api/zone/restore", None, True),
        ("POST", "/4tsuite/link", None, True),
        ("POST", "/admin/api/fmg-selftest", "admin.api_fmg_selftest", False),
        ("GET", "/admin/api/settings", "admin.api_settings", False),
        ("POST", "/api/hygiene/adoms/Ent-1/network/lookup", None, False),
    ],
)
def test_blocked_write(method, path, endpoint, blocked):
    assert demo.blocked_write(method, path, endpoint) is blocked


def test_email_is_refused(demo_on):
    from app import smtp_client

    with pytest.raises(demo.DemoRefused):
        smtp_client.send_email(["someone@example.com"], "subject", "body")


def test_file_transfer_is_refused(demo_on):
    from app import backup_scheduler

    with pytest.raises(demo.DemoRefused):
        backup_scheduler.transfer_file({}, "/tmp/nothing", "nothing")
    assert backup_scheduler.test_connection({})["success"] is False


def test_log_usage_lookup_is_refused(demo_on):
    from app import log_usage_client

    assert log_usage_client.test_connection()["ok"] is False


def test_ai_is_off(demo_on):
    from app.ai_narrate import ai_enabled
    from app.llm.base import LLMError

    assert ai_enabled() is False
    with pytest.raises(LLMError, match="Demo mode"):
        _real_get_provider()


def test_refuse_outbound_is_a_no_op_outside_demo(monkeypatch):
    monkeypatch.setattr(Config, "DEMO_MODE", False)
    demo.refuse_outbound("email")


# ── The running app ──────────────────────────────────────────────────────────


def test_login_page_shows_banner_and_demo_accounts(demo_app):
    body = demo_app.test_client().get("/login").get_data(as_text=True)
    assert "demo-banner" in body
    assert "demo-admin" in body and demo.DEMO_PASSWORD in body


def test_demo_admin_sees_the_synthetic_estate(demo_app):
    client = demo_app.test_client()
    _sign_in(client)
    assert [a["name"] for a in client.get("/api/adoms").get_json()] == [
        "Ent-1",
        "Ent-2",
        "Ent-3",
    ]
    assert len(client.get("/api/adoms/Ent-1/devices").get_json()) == 11
    assert client.get("/").status_code == 200


def test_demo_network_diagram_draws_the_diagram_fleet(demo_app):
    client = demo_app.test_client()
    token = _sign_in(client)
    assert client.get("/network-diagram").status_code == 200
    resp = client.post(
        "/api/diagram/adoms/Ent-1/build",
        json={"devices": ["FW-DAL-CORE", "FW-BRANCH-07"], "mode": "config"},
        headers={"X-CSRF-Token": token},
    )
    assert resp.status_code == 200
    graph = resp.get_json()
    by_id = {f["id"]: f for f in graph["firewalls"]}
    # FW-MSP-EDGE is pulled in as a peer of FW-DAL-CORE.
    assert by_id["FW-MSP-EDGE"]["peer"] is True
    assert by_id["FW-BRANCH-07"]["in_sync"] is False
    kinds = {(link["kind"], link.get("network", "")) for link in graph["links"]}
    assert ("subnet", "192.0.2.0/30") in kinds
    assert any(
        link["kind"] == "ipsec" and "to-msp" in link["name"] for link in graph["links"]
    )
    assert any(stub.get("dialup") for stub in graph["stubs"])
    # FW-BRANCH-07 shares nothing with the others, so a cloud sits between them.
    assert graph["clouds"]


def test_demo_network_diagram_live_mode_has_synthetic_link_state(demo_app):
    client = demo_app.test_client()
    token = _sign_in(client)
    resp = client.post(
        "/api/diagram/adoms/Ent-1/build",
        json={"devices": ["FW-DAL-CORE", "FW-BRANCH-07"], "mode": "live"},
        headers={"X-CSRF-Token": token},
    )
    assert resp.status_code == 200
    graph = resp.get_json()
    assert graph["mode"] == "live"
    by_id = {f["id"]: f for f in graph["firewalls"]}
    assert {f["live"]["state"] for f in graph["firewalls"]} == {"ok"}
    pills = {
        (fw, p["name"]): p
        for fw, f in by_id.items()
        for v in f["vdoms"]
        for top in v["interfaces"]
        for p in [top, *top["children"]]
    }
    assert pills[("FW-BRANCH-07", "wan2")]["live"] == "down"
    assert pills[("FW-BRANCH-07", "wan1")]["live"] == "up"
    assert pills[("FW-DAL-CORE", "port6")]["live"] == "admin-down"
    assert pills[("FW-DAL-CORE", "vlan110")]["live"] == "up"
    # The DAL-MSP back-to-back /30 is down (MSP port1 reports no link) ...
    subnet = next(lk for lk in graph["links"] if lk.get("network") == "192.0.2.0/30")
    assert subnet["status"] == "down"
    # ... while the tunnel over wan1 is up, and two dial-up clients are connected.
    tunnel = next(lk for lk in graph["links"] if lk["kind"] == "ipsec")
    assert tunnel["status"] == "up"
    dialup = next(s for s in graph["stubs"] if s.get("dialup"))
    assert (dialup["status"], dialup["clients"]) == ("up", 2)
    assert any(
        lk["status"] == "up" for lk in graph["links"] if lk["kind"] == "vdom-link"
    )


def test_demo_network_diagram_details_card(demo_app):
    client = demo_app.test_client()
    _sign_in(client)
    resp = client.get("/api/diagram/adoms/Ent-1/devices/FW-DAL-CORE/details")
    assert resp.status_code == 200
    card = resp.get_json()
    assert card["model"] == "FortiGate-600F"
    assert card["ha"]["mode"] == "a-p"
    assert [m["role"] for m in card["ha"]["members"]] == ["primary", "secondary"]
    assert card["policy_packages"]
    assert card["health"]["cpu"] == 34.0
    assert card["health"]["sessions"] == 182400
    assert card["ipsec"]["dialup_clients"] == 2
    assert card["routing"]["bgp"] == {"up": 1, "total": 2, "down": ["192.0.2.2"]}
    assert card["routing"]["ospf"]["up"] == 1
    assert card["license"] is not None
    assert card["unread"] == []
    msp = client.get("/api/diagram/adoms/Ent-1/devices/FW-MSP-EDGE/details").get_json()
    assert msp["health"]["status"] == "yellow"
    assert msp["interfaces"]["down_names"] == ["port1"]
    assert msp["ipsec"]["down_names"] == ["to-partner"]
    # Any other demo firewall gets steady made-up usage figures.
    other = client.get("/api/diagram/adoms/Ent-1/devices/FW-Ent-1-0001/details")
    assert other.get_json()["health"]["cpu"] is not None


def test_demo_viewer_has_the_network_diagram_tab(demo_app):
    client = demo_app.test_client()
    token = _sign_in(client, "demo-viewer")
    assert client.get("/network-diagram").status_code == 200
    resp = client.post(
        "/api/diagram/adoms/Ent-1/build",
        json={"devices": ["FW-MSP-EDGE"]},
        headers={"X-CSRF-Token": token},
    )
    assert resp.status_code == 200
    # Exporting only writes a log line, so it works in demo mode too.
    resp = client.post(
        "/api/diagram/adoms/Ent-1/export-log",
        json={"format": "html", "devices": ["FW-MSP-EDGE"]},
        headers={"X-CSRF-Token": token},
    )
    assert resp.status_code == 204


def test_demo_viewer_is_limited_to_two_adoms(demo_app):
    client = demo_app.test_client()
    _sign_in(client, "demo-viewer")
    assert [a["name"] for a in client.get("/api/adoms").get_json()] == [
        "Ent-1",
        "Ent-2",
    ]
    assert client.get("/admin/").status_code == 403


def test_admin_changes_are_refused(demo_app):
    client = demo_app.test_client()
    token = _sign_in(client)
    resp = client.put("/admin/api/settings", json={}, headers={"X-CSRF-Token": token})
    assert resp.status_code == 403
    assert resp.get_json()["error"] == demo.BLOCKED_MESSAGE


def test_banner_absent_outside_demo(app_ctx):
    body = app_ctx.test_client().get("/login").get_data(as_text=True)
    assert "demo-banner" not in body


def test_outbound_schedulers_are_marked_started(demo_app, monkeypatch):
    from app import start_all_schedulers

    started = []
    monkeypatch.setattr(demo_app.config, "setdefault", lambda k, v: started.append(k))
    # Only the demo prelude runs: stop before any real scheduler starts.
    monkeypatch.setattr(
        demo_app.config,
        "get",
        lambda *a, **k: (_ for _ in ()).throw(StopIteration),
    )
    with pytest.raises(StopIteration):
        start_all_schedulers(demo_app)
    assert set(started) == demo.SKIPPED_SCHEDULERS
