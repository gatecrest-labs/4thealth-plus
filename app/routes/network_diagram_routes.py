"""Network Diagram tab: /network-diagram page and /api/diagram/* endpoints.

``mode: "config"`` draws FortiManager's copy of the config; ``mode: "live"``
draws the same topology colored by live link and tunnel state. Every call is a
read; see ``app/network_diagram_data.py`` and ``docs/network-diagram.md``.
"""

import logging

from flask import Blueprint, jsonify, render_template, request, session

from app import inventory, network_diagram_data, network_diagram_details, registry
from app.app_logger import app_log
from app.config import Config
from app.decorators import check_adom_access, tab_required
from app.fmg_client import FMGError
from app.fmg_helpers import make_client
from app.security import internal_api_error, upstream_api_error

bp = Blueprint("network_diagram", __name__)
logger = logging.getLogger(__name__)

EXPORT_FORMATS = ("html", "pdf", "print")

registry.register(
    "network_diagram", "🕸️ Network Diagram", "network_diagram.network_diagram_page"
)

_AREA = "network_diagram"


@bp.route("/network-diagram")
@tab_required("network_diagram")
def network_diagram_page():
    return render_template(
        "network_diagram.html",
        footer=Config.NETWORK_DIAGRAM_FOOTER,
        max_selected=network_diagram_data.MAX_SELECTED,
    )


@bp.route("/api/diagram/adoms")
@tab_required("network_diagram")
def diagram_adoms():
    """ADOMs the user may open (FortiManager's own "Forti*" ADOMs left out)."""
    from app.groups import get_allowed_adoms

    try:
        with make_client() as client:
            raw = inventory.adoms(client)
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    names = []
    for a in raw:
        if isinstance(a, dict):
            name = str(a.get("name") or a.get("adom") or "")
            if name and not name.lower().startswith("forti"):
                names.append(name)
    allowed = get_allowed_adoms(
        session.get("user", ""), ad_groups=session.get("ad_groups", [])
    )
    if allowed is not None:
        names = [n for n in names if n in allowed]
    return jsonify([{"name": n} for n in names])


@bp.route("/api/diagram/adoms/<adom>/devices")
@tab_required("network_diagram")
def diagram_devices(adom: str):
    """The firewall picker: name, model, firmware, HA mode, VDOMs, sync state."""
    if err := check_adom_access(adom):
        return err
    try:
        with make_client() as client:
            devices = inventory.devices(client, adom) or []
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    items = [
        network_diagram_data.device_summary(d)
        for d in devices
        if isinstance(d, dict) and d.get("name")
    ]
    items.sort(key=lambda d: d["name"].lower())
    return jsonify(items)


@bp.route("/api/diagram/adoms/<adom>/build", methods=["POST"])
@tab_required("network_diagram")
def diagram_build(adom: str):
    """Build the diagram graph.

    Body: ``{"devices": ["FW-A", "FW-B"], "mode": "config" | "live"}``. Live
    mode reads link and tunnel state from each firewall through FortiManager;
    it's never cached, because a stored link state isn't live.
    """
    if err := check_adom_access(adom):
        return err
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "config")
    if mode not in ("config", "live"):
        return jsonify({"error": 'mode must be "config" or "live"'}), 400
    names = data.get("devices")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return jsonify({"error": "devices must be a list of firewall names"}), 400
    names = [n.strip() for n in names if n.strip()]
    if not names:
        return jsonify({"error": "Pick at least one firewall"}), 400
    if len(names) > network_diagram_data.MAX_SELECTED:
        return jsonify(
            {
                "error": f"Pick up to {network_diagram_data.MAX_SELECTED} firewalls "
                "per diagram"
            }
        ), 400
    try:
        with make_client() as client:
            devices = inventory.devices(client, adom) or []
        graph = network_diagram_data.collect(adom, names, devices, mode)
    except network_diagram_data.UnknownDevices as exc:
        return jsonify(
            {"error": f"Not a firewall in {adom}: {', '.join(exc.names)}"}
        ), 404
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    return jsonify(graph)


@bp.route("/api/diagram/adoms/<adom>/devices/<name>/details")
@tab_required("network_diagram")
def diagram_device_details(adom: str, name: str):
    """One firewall's details card: health, HA, license, policy package, state.

    Read when the user opens the card, never cached. A firewall FortiManager
    shows as disconnected is not asked through the proxy; see
    ``app/network_diagram_details.py``.
    """
    if err := check_adom_access(adom):
        return err
    name = name.strip()
    if not name or len(name) > 80:
        return jsonify({"error": "Not a firewall name"}), 400
    try:
        with make_client() as client:
            devices = inventory.devices(client, adom) or []
        card = network_diagram_details.collect(adom, name, devices)
    except network_diagram_details.UnknownFirewall:
        return jsonify({"error": f"Not a firewall in {adom}: {name}"}), 404
    except FMGError as exc:
        return upstream_api_error(_AREA, exc)
    except Exception as exc:
        return internal_api_error(_AREA, exc)
    return jsonify(card)


@bp.route("/api/diagram/adoms/<adom>/export-log", methods=["POST"])
@tab_required("network_diagram")
def diagram_export_log(adom: str):
    """Record that a diagram was exported (who, ADOM, firewalls, format, Hide IPs).

    The export itself is built in the browser; this only writes a log line, so
    a diagram leaving the app as a file or on paper leaves a trace (CIP-011).
    Body: ``{"format": "html"|"pdf"|"print", "devices": [names], "mode":
    "config"|"live", "hide_ips": bool}``.
    """
    if err := check_adom_access(adom):
        return err
    data = request.get_json(silent=True) or {}
    fmt = data.get("format")
    if fmt not in EXPORT_FORMATS:
        return jsonify({"error": 'format must be "html", "pdf" or "print"'}), 400
    mode = data.get("mode", "config")
    if mode not in ("config", "live"):
        return jsonify({"error": 'mode must be "config" or "live"'}), 400
    names = data.get("devices") or []
    if not isinstance(names, list):
        return jsonify({"error": "devices must be a list of firewall names"}), 400
    names = [n.strip()[:80] for n in names if isinstance(n, str) and n.strip()][
        : network_diagram_data.MAX_SELECTED
    ]
    hide_ips = data.get("hide_ips") is True
    user = session.get("user", "")
    app_log(
        "INFO",
        _AREA,
        "Network diagram exported",
        by=user,
        adom=adom,
        format=fmt,
        mode=mode,
        hide_ips=hide_ips,
        devices=names,
    )
    logger.info(
        "Network diagram exported by %s: adom=%s format=%s mode=%s hide_ips=%s "
        "devices=%s",
        user,
        adom,
        fmt,
        mode,
        hide_ips,
        ",".join(names),
    )
    return "", 204
