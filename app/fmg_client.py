"""FortiManager JSON-RPC client — read-only, no device changes."""

import contextlib
import functools
import hashlib
import json
import os
import re
import tempfile
import threading
import time
import warnings

import urllib3

from app import fmg_access, fmg_metrics
from app.config import Config

try:  # POSIX only; the app runs on Linux/macOS
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

if os.environ.get("FMG_SUPPRESS_INSECURE_WARNING", "true").lower() == "true":
    warnings.filterwarnings(
        "ignore", category=urllib3.exceptions.InsecureRequestWarning
    )

PROXY_ENDPOINTS = [
    {
        "key": "system_status",
        "label": "System status",
        "resource": "/api/v2/monitor/system/status?vdom=root",
        "required": True,
    },
    {
        "key": "cpu",
        "label": "CPU usage",
        "resource": "/api/v2/monitor/system/resource/usage?resource=cpu&interval=1-min&vdom=root",
        "required": True,
    },
    {
        "key": "mem",
        "label": "Memory usage",
        "resource": "/api/v2/monitor/system/resource/usage?resource=mem&interval=1-min&vdom=root",
        "required": True,
    },
    {
        "key": "interfaces",
        "label": "Interfaces",
        "resource": "/api/v2/monitor/system/interface?vdom=*",
        "required": False,
    },
    {
        "key": "interfaces_cfg",
        "label": "Interface config",
        "resource": "/api/v2/cmdb/system/interface?vdom=root",
        "required": False,
    },
    {
        "key": "performance",
        "label": "Performance",
        "resource": "/api/v2/monitor/system/performance/status?vdom=root",
        "required": False,
    },
    {
        "key": "ha_status",
        "label": "HA status",
        "resource": "/api/v2/monitor/system/ha-status?vdom=root",
        "required": False,
    },
    {
        "key": "ipv4_routes",
        "label": "IPv4 routes",
        "resource": "/api/v2/monitor/router/ipv4?vdom=*",
        "required": False,
    },
    {
        "key": "ipv6_routes",
        "label": "IPv6 routes",
        "resource": "/api/v2/monitor/router/ipv6?vdom=*",
        "required": False,
    },
    {
        "key": "bgp_neighbors",
        "label": "BGP neighbors",
        "resource": "/api/v2/monitor/router/bgp/neighbors?vdom=*",
        "required": False,
    },
    {
        "key": "bgp_paths",
        "label": "BGP paths",
        "resource": "/api/v2/monitor/router/bgp/paths?vdom=*",
        "required": False,
    },
    {
        "key": "ospf_neighbors",
        "label": "OSPF neighbors",
        "resource": "/api/v2/monitor/router/ospf/neighbors?vdom=*",
        "required": False,
    },
    {
        "key": "ipsec",
        "label": "IPsec tunnels",
        "resource": "/api/v2/monitor/vpn/ipsec?vdom=root",
        "required": False,
    },
    {
        "key": "license_status",
        "label": "License status",
        "resource": "/api/v2/monitor/license/status",
        "required": False,
    },
]


def _env_int(name: str, default: int) -> int:
    """Positive int from the environment, else ``default`` (bad values ignored)."""
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


# How long one FMG task (stage / preview) may run before we give up. FMG 8.0
# stage tasks have been seen taking ~110s when the FMG is busy, so raise this
# (FMG_PREVIEW_TIMEOUT_SECS) in slow environments.
PREVIEW_TIMEOUT_SECS = _env_int("FMG_PREVIEW_TIMEOUT_SECS", 120)
# How long a preview waits for another preview on the same FortiManager to finish.
PREVIEW_LOCK_WAIT_SECS = _env_int("FMG_PREVIEW_LOCK_WAIT_SECS", 900)
_PREVIEW_LOCK_DIR = tempfile.gettempdir()
_thread_locks: dict[str, threading.Lock] = {}  # fallback when fcntl is unavailable
_thread_locks_guard = threading.Lock()


@contextlib.contextmanager
def _adom_preview_lock(base_url: str, adom: str, wait_secs: float | None = None):
    """Serialise install-preview staging per FortiManager (across all ADOMs).

    FMG keeps ONE staged install-preview at a time, and that holds across ADOMs: a
    second ``install/package`` replaces the first one's context even in another
    ADOM, so overlapping previews (an interactive click during a scheduled job)
    lost their diffs or queued behind each other and blew the task timeout. An OS
    file lock (``flock``) covers both threads and the gunicorn worker processes
    that share a temp directory (web and collector too, on one host unless a
    systemd unit sets ``PrivateTmp``). Separate containers do NOT share it and
    are serialised only by FMG itself. *adom* is used only in the timeout message.
    """
    wait = PREVIEW_LOCK_WAIT_SECS if wait_secs is None else wait_secs
    key = hashlib.sha256(base_url.encode()).hexdigest()[:16]
    deadline = time.monotonic() + wait

    def _timeout() -> FMGError:
        return FMGError(
            f"Timed out after {wait}s waiting for another install preview on this "
            f"FortiManager to finish before previewing ADOM '{adom}' "
            "(FMG_PREVIEW_LOCK_WAIT_SECS)"
        )

    if fcntl is None:  # pragma: no cover
        with _thread_locks_guard:
            lock = _thread_locks.setdefault(key, threading.Lock())
        if not lock.acquire(timeout=wait):
            raise _timeout()
        try:
            yield
        finally:
            lock.release()
        return

    fd = os.open(
        os.path.join(_PREVIEW_LOCK_DIR, f"4thealth-preview-{key}.lock"),
        os.O_CREAT | os.O_RDWR,
        0o600,
    )
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise _timeout() from None
                time.sleep(0.25)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the flock


_CONF_STATUS_MAP = {0: "unknown", 1: "insync", 2: "outofsync"}
# db_status: whether FMG DB has been modified since the last install
_DB_STATUS_MAP = {0: "unknown", 1: "nomod", 2: "modified"}


def _status_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def normalize_sync_status(devices: list) -> list:
    """Copies of *devices* with ``conf_status``/``db_status`` as strings.

    Pure: the input (e.g. rows held by the inventory store) is never mutated.
    Non-dict entries are skipped, unknown values become ``"unknown"``.
    """
    result = []
    for d in devices:
        if not isinstance(d, dict):
            continue
        out = dict(d)
        out["conf_status"] = _CONF_STATUS_MAP.get(
            _status_int(d.get("conf_status", 0)), "unknown"
        )
        out["db_status"] = _DB_STATUS_MAP.get(
            _status_int(d.get("db_status", 0)), "unknown"
        )
        result.append(out)
    return result


def pkg_status_for(rows: list, device: str, vdom_names: list) -> str:
    """Package status for one device from ADOM-wide ``_package/status`` rows.

    Same answer as ``FMGClient.get_device_pkg_status``: ``"modified"`` if any
    listed VDOM is modified/conflict, ``"nomod"`` if any is installed, else
    ``""`` (unassigned, missing or unknown).
    """
    wanted = set(vdom_names)
    found_nomod = False
    for row in rows:
        if not isinstance(row, dict) or row.get("dev") != device:
            continue
        if row.get("vdom") not in wanted:
            continue
        status = row.get("status", "")
        if status in ("modified", "conflict"):
            return "modified"
        if status == "installed":
            found_nomod = True
    return "nomod" if found_nomod else ""


_SUMMARY_KEYWORDS = [
    (["firewall policy", "firewall policy6"], "firewall_policy"),
    (
        ["router static", "router policy", "router ospf", "router bgp", "router rip"],
        "routing",
    ),
    (["firewall address", "firewall addrgrp", "firewall wildcard-fqdn"], "address"),
    (["firewall service"], "service"),
    (
        [
            "system global",
            "system interface",
            "system settings",
            "system admin",
            "system dns",
        ],
        "system",
    ),
]


def _classify_lines(content: str) -> list:
    """Classify each line in a FortiOS CLI diff block as add/remove/modify."""
    changes = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("==="):
            continue
        if stripped.startswith(("delete ", "unset ")):
            changes.append({"type": "remove", "line": line})
        elif stripped.startswith(("config ", "end", "edit ", "next")):
            changes.append({"type": "modify", "line": line})
        elif stripped.startswith("set "):
            changes.append({"type": "add", "line": line})
        else:
            changes.append({"type": "modify", "line": line})
    return changes


def _split_vdom_blocks(raw: str) -> list[tuple[str, str]]:
    """Split raw FMG diff text into (vdom_name, content) blocks.

    FMG uses two formats depending on version/mode:
      Format A (standalone marker):  a bare line "vdom <name>" separates sections.
      Format B (nested config block): "config vdom\\n    edit <name>\\n...\\n    next\\nend"
        wraps ALL vdoms inside a single config vdom block with multiple edit/next pairs.

    Returns list of (name, content) tuples, or [("root", raw)] if no markers found.
    """
    # Format A: standalone "vdom <name>" line
    split_a = re.split(r"^\s*vdom\s+(\S+)\s*$", raw, flags=re.MULTILINE)
    if len(split_a) > 1:
        blocks = []
        for i in range(1, len(split_a), 2):
            vname = split_a[i].strip()
            content = split_a[i + 1] if i + 1 < len(split_a) else ""
            blocks.append((vname, content))
        return blocks

    # Format B: "config vdom\n    edit <name>\n    ...\n    next\nend".
    # FMG 7.4/7.6 puts ALL vdoms inside a single config vdom...end block with
    # multiple edit <vdom> / next pairs at the same indentation level.  The old
    # code only captured the FIRST edit line, discarding every vdom after root.
    # Fix: detect the indentation of the first edit (the vdom-level indent), then
    # collect ALL edit lines at exactly that indent depth, each spanning from its
    # own "edit" to the next same-level "edit" (or end of block).
    config_vdom_blocks = re.split(
        r"^config\s+vdom\s*$", raw, flags=re.MULTILINE | re.IGNORECASE
    )
    if len(config_vdom_blocks) > 1:
        blocks = []
        for block in config_vdom_blocks[1:]:
            # Determine vdom-level indent from the first "edit" line found.
            # Use [ \t]+ (not \s+) to avoid capturing the preceding newline
            # as part of the indent when re.search scans the block string.
            first_edit = re.search(
                r"^([ \t]+)edit\s+(\S+)\s*$", block, flags=re.MULTILINE
            )
            if not first_edit:
                continue
            indent = first_edit.group(1)
            # Find ALL edit lines at exactly this indent level — these are vdom
            # names.  Deeper indents belong to per-vdom diff content (policies,
            # address objects, etc.) and must not be treated as vdom boundaries.
            edit_pat = re.compile(
                rf"^{re.escape(indent)}edit\s+(\S+)\s*$", flags=re.MULTILINE
            )
            edit_matches = list(edit_pat.finditer(block))
            for i, m in enumerate(edit_matches):
                vname = m.group(1).strip('"')
                start = m.end()
                end = (
                    edit_matches[i + 1].start()
                    if i + 1 < len(edit_matches)
                    else len(block)
                )
                content = block[start:end]
                # Strip vdom-level "next" wrapper and the closing "end" of the
                # config vdom block — these belong to the outer structure, not
                # to each vdom's diff content.
                content = re.sub(
                    rf"^{re.escape(indent)}next\s*$", "", content, flags=re.MULTILINE
                )
                content = re.sub(
                    r"^\s*end\s*$", "", content, count=1, flags=re.MULTILINE
                )
                blocks.append((vname, content))
        if blocks:
            return blocks

    return [("root", raw)]


def parse_preview_diff(raw: str) -> dict:
    """Parse raw FMG install-preview CLI text into structured diff.

    Returns:
        {
          "summary": {"firewall_policy": int, "routing": int, ...},
          "vdoms": [{"name": str, "changes": [{"type": str, "line": str}]}],
          "raw": str,
        }
    """
    empty_summary = {
        "firewall_policy": 0,
        "routing": 0,
        "address": 0,
        "service": 0,
        "system": 0,
        "other": 0,
    }
    if not raw or not raw.strip() or raw.strip() == "=== No preview result ===":
        return {
            "summary": empty_summary,
            "vdoms": [{"name": "root", "changes": []}],
            "raw": raw,
        }

    # FMG may emit several `config vdom` blocks for the same VDOM (one per
    # changed config section); merge them so each VDOM appears once.
    merged: dict[str, str] = {}
    for vname, content in _split_vdom_blocks(raw):
        merged[vname] = merged[vname] + "\n" + content if vname in merged else content
    vdom_blocks = list(merged.items())

    summary = dict(empty_summary)
    vdoms_out = []

    for vname, content in vdom_blocks:
        changes = _classify_lines(content)
        # Count config blocks per category
        for line_obj in changes:
            line = line_obj["line"].strip().lower()
            if line.startswith("config "):
                block = line[len("config ") :]
                cat = "other"
                for keywords, key in _SUMMARY_KEYWORDS:
                    if any(block.startswith(k) for k in keywords):
                        cat = key
                        break
                summary[cat] += 1
        vdoms_out.append({"name": vname, "changes": changes})

    return {"summary": summary, "vdoms": vdoms_out, "raw": raw}


_FMG_VERSION_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:\s*[-,]?\s*build\s*0*(\d+))?", re.IGNORECASE
)


@functools.total_ordering
class FMGVersion:
    """A parsed FortiManager release, e.g. ``v8.0.2-build0198``.

    Orders on (major, minor, patch) only — the build number is informational —
    and compares against plain tuples, so ``client.version >= (7, 6)`` works.
    """

    __slots__ = ("build", "major", "minor", "patch")

    def __init__(self, major: int, minor: int, patch: int, build: int | None = None):
        self.major, self.minor, self.patch, self.build = major, minor, patch, build

    @property
    def train(self) -> str:
        """Release train as ``"major.minor"`` (e.g. ``"8.0"``)."""
        return f"{self.major}.{self.minor}"

    @property
    def _key(self) -> tuple:
        return (self.major, self.minor, self.patch)

    @staticmethod
    def _other_key(other):
        if isinstance(other, FMGVersion):
            return other._key
        if isinstance(other, tuple):
            return other
        return None

    def __eq__(self, other):
        key = self._other_key(other)
        return NotImplemented if key is None else self._key == key

    def __lt__(self, other):
        key = self._other_key(other)
        return NotImplemented if key is None else self._key < key

    def __hash__(self):
        return hash(self._key)

    def __repr__(self):
        return f"FMGVersion({self.major}.{self.minor}.{self.patch}, build={self.build})"


def parse_fmg_version(raw) -> "FMGVersion | None":
    """Parse the ``Version`` field of FMG ``/sys/status``.

    Handles both observed shapes: ``v7.4.5,build2360,240702 (GA)`` (7.x) and
    ``v8.0.2-build0198 261006 (GA.F)`` (8.0). Returns None when unparseable.
    """
    if not isinstance(raw, str):
        return None
    m = _FMG_VERSION_RE.search(raw)
    if not m:
        return None
    major, minor, patch, build = m.groups()
    return FMGVersion(int(major), int(minor), int(patch), int(build) if build else None)


class FMGError(Exception):
    """An FMG JSON-RPC failure. ``code`` is FMG's status code when known
    (e.g. ``-11`` = no permission), else None."""

    def __init__(self, message: str = "", code: int | None = None):
        super().__init__(message)
        self.code = code


def _rpc_ok(data) -> bool:
    """True unless any ``result[].status.code`` in an FMG JSON-RPC reply is non-zero."""
    try:
        return all(
            (r.get("status") or {}).get("code", 0) == 0 for r in data.get("result", [])
        )
    except Exception:
        return True


_OBJECT_PATHS = {
    "address": "obj/firewall/address",
    "addrgrp": "obj/firewall/addrgrp",
    "vip": "obj/firewall/vip",
    "ippool": "obj/firewall/ippool",
    "service": "obj/firewall/service/custom",
    "svcgrp": "obj/firewall/service/group",
}
_GLOBAL_OBJECT_KINDS = frozenset({"address", "addrgrp", "vip", "ippool"})


def _object_urls(adom: str, kind: str, scope: str) -> list[str]:
    """URLs holding *kind* objects for *scope* (local ADOM first, then global)."""
    path = _OBJECT_PATHS[kind]
    urls = []
    if scope in ("all", "local"):
        urls.append(f"/pm/config/adom/{adom}/{path}")
    if scope in ("all", "global") and kind in _GLOBAL_OBJECT_KINDS:
        urls.append(f"/pm/config/global/{path}")
    return urls


def _as_fmg_error(exc: Exception) -> "FMGError":
    return exc if isinstance(exc, FMGError) else FMGError(str(exc))


class FMGClient:
    def __init__(
        self,
        host: str,
        username: str = "",
        password: str = "",
        token: str = "",
        verify_ssl: bool = True,
        timeout: int = 30,
    ):
        self.base_url = f"https://{host}/jsonrpc"
        self.username = username
        self.password = password
        self.token = token
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = None
        self._req_id = 0
        self._http = fmg_access.get_session(verify_ssl)
        self._version: FMGVersion | None = None
        # op name -> {url, code, message} for failures a method swallowed.
        self.degraded: dict[str, dict] = {}
        # Per-thread stack of lists collecting transport-level proxy failures
        # (see capture_proxy_failures).
        self._capture = threading.local()
        # Opt-in traffic capture for building test fixtures (see fmg_recorder).
        self._recorder = None
        if Config.DEMO_MODE:
            # Demo mode never leaves the process: answer from the synthetic,
            # read-only FortiManager, and refuse any host that is not a demo host.
            from app.demo_fmg import get_backend, is_demo_host

            if not is_demo_host(host):
                raise FMGError(
                    f"Demo mode: refusing to contact {host!r}; demo mode only uses the "
                    "built-in synthetic FortiManager (*.demo.invalid hosts)."
                )
            self._post = get_backend().post
            return
        record_file = os.environ.get("FMG_RECORD_FILE")
        if record_file:
            from app.fmg_recorder import Recorder

            self._recorder = Recorder(record_file)

    @property
    def version(self) -> "FMGVersion | None":
        """The FortiManager's own release, fetched lazily and cached on success.

        Returns None (never raises) if ``/sys/status`` is unreachable or the
        token cannot read it, so callers must treat "unknown version" as
        "use the most compatible behaviour".
        """
        if self._version is None:
            try:
                raw = self.get_system_status().get("Version")
            except Exception:
                return None
            self._version = parse_fmg_version(raw)
        return self._version

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _post(self, body: dict, timeout: int | None = None) -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        method = str(body.get("method", ""))
        retries = max(0, Config.FMG_RETRIES or 0)
        call_seconds = 0.0  # last HTTP attempt only: no slot wait, no backoff
        ok = False
        attempt = 0
        waited_total = 0.0
        try:
            while True:
                attempt += 1
                try:
                    with fmg_access.slot() as waited:
                        waited_total += waited
                        attempt_started = time.monotonic()
                        try:
                            resp = self._http.post(
                                self.base_url,
                                json=body,
                                verify=self.verify_ssl,
                                timeout=timeout
                                if timeout is not None
                                else self.timeout,
                                headers=headers,
                            )
                        finally:
                            call_seconds = time.monotonic() - attempt_started
                        resp.raise_for_status()
                    data = resp.json()
                    ok = _rpc_ok(data)
                    break
                except Exception as exc:
                    status = getattr(
                        getattr(exc, "response", None), "status_code", None
                    )
                    if attempt <= retries and fmg_access.is_retryable(
                        method, exc, status
                    ):
                        fmg_access.sleep(fmg_access.backoff_delay(attempt))
                        continue
                    raise
        finally:
            first = (body.get("params") or [{}])[0]
            fmg_metrics.record(
                method,
                first.get("url", "") if isinstance(first, dict) else "",
                call_seconds,
                ok,
            )
            fmg_metrics.record_access(
                max(0, attempt - 1), waited_total, fmg_access.peak_inflight()
            )
            fmg_metrics.flush()
        if self._recorder is not None:
            self._recorder.record(body, data)
        return data

    def login(self):
        # Bearer token auth — no login call needed
        if self.token:
            return
        body = {
            "id": self._next_id(),
            "method": "exec",
            "params": [
                {
                    "url": "/sys/login/user",
                    "data": {"user": self.username, "passwd": self.password},
                }
            ],
        }
        data = self._post(body)
        result = data.get("result", [{}])[0]
        if result.get("status", {}).get("code", -1) != 0:
            raise FMGError("Authentication failed")
        self.session = data["session"]

    def logout(self):
        # Bearer token auth — no logout call needed
        if self.token:
            return
        if not self.session:
            return
        try:
            self._post(
                {
                    "id": self._next_id(),
                    "method": "exec",
                    "session": self.session,
                    "params": [{"url": "/sys/logout"}],
                }
            )
        except Exception:
            pass
        self.session = None

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *_):
        self.logout()

    def _get(self, url: str) -> dict:
        body = {
            "id": self._next_id(),
            "method": "get",
            "params": [{"url": url}],
        }
        if self.session:
            body["session"] = self.session
        data = self._post(body)
        result = data.get("result", [{}])[0]
        status = result.get("status", {})
        if status.get("code", -1) != 0:
            raise FMGError(f"FMG error on {url}: {status}", code=status.get("code"))
        return result.get("data", {})

    def _note_degraded(self, op: str, url: str, exc: Exception) -> None:
        """Record a failure that the caller chose to swallow.

        Return values of the swallowing method are unchanged (still ``{}`` /
        ``[]``); this only makes the failure observable so "no data" can be
        told apart from "FMG refused" — see ``degraded``.
        """
        self.degraded[op] = {
            "url": url,
            "code": getattr(exc, "code", None),
            "message": str(exc),
        }

    def get_system_status(self) -> dict:
        """Return FortiManager /sys/status."""
        return self._get("/sys/status")

    def get_performance(self) -> dict:
        """Return FortiManager CPU/memory.

        Tries ``/sys/resource/performance``; FMG 8.0 answers that (and
        ``/sys/resource/usage``) with -11 "No permission" even for a
        Super_User token, but serves the same figures from
        ``/cli/global/system/performance`` (different shape; see
        ``api_routes._parse_cpu`` / ``_parse_mem``).
        """
        try:
            return self._get("/sys/resource/performance")
        except Exception as exc:
            try:
                data = self._get("/cli/global/system/performance")
                if data:
                    return data
            except Exception:
                pass
            self._note_degraded("get_performance", "/sys/resource/performance", exc)
            return {}

    def get_resource_usage(self) -> dict:
        """Alternative CPU/mem endpoint used on some FMG versions."""
        try:
            return self._get("/sys/resource/usage")
        except Exception as exc:
            self._note_degraded("get_resource_usage", "/sys/resource/usage", exc)
            return {}

    def get_adoms(self) -> list:
        return self._get("/dvmdb/adom") or []

    def get_devices(self, adom: str) -> list:
        return self._get(f"/dvmdb/adom/{adom}/device") or []

    def get_devices_with_sync_status(self, adom: str) -> list:
        """Return devices in an ADOM with normalized conf_status and db_status strings."""
        return normalize_sync_status(self._get(f"/dvmdb/adom/{adom}/device") or [])

    def get_adom_package_status(self, adom: str) -> list:
        """Package install status for every device/VDOM in an ADOM, in one call.

        GET /pm/config/adom/<adom>/_package/status returns
        ``[{dev, vdom, pkg, status, ...}]`` (confirmed on FMG 8.0.2); the per-device
        URL it replaces cost one call per device per VDOM.
        """
        data = self._get(f"/pm/config/adom/{adom}/_package/status")
        return data if isinstance(data, list) else []

    def get_install_preview(self, adom: str, device: str) -> str:
        """Trigger FMG install preview for device, poll until done, return raw CLI diff text.

        Implements the 4-step chained workflow required for FMG 7.4.4+:
          1. securityconsole/install/package  flags=["preview"] — stage the package
          2. securityconsole/install/preview  flags=["none"]    — generate combined diff
          3. securityconsole/preview/result                     — fetch CLI text
          4. securityconsole/package/cancel/install             — cleanup (best-effort)

        Scope uses name-based {"name": device, "vdom": vdom_name} format — OID-based scope
        was silently broken by FMG 7.4.4.

        Raises FMGError on task failure or timeout.
        Returns empty string if device has no pending changes.
        """
        vdoms = self.get_device_vdoms(adom, device)
        vdom_names = (
            [
                v.get("name", "root")
                for v in vdoms
                if isinstance(v, dict) and v.get("name")
            ]
            if vdoms
            else ["root"]
        )

        # Resolve per-vdom package assignments. Build a pkg→[vdom] map so each
        # staging cycle can use a scope containing ONLY the VDOMs assigned to
        # that specific package. Passing all VDOMs in one global scope confuses
        # FMG's staging context for per-VDOM packages and causes preview/result
        # to return an empty diff even for modified packages.
        #
        # ALL assigned packages are staged (not just "modified" ones): with
        # per-package staging cycles, staging an installed package just yields
        # an empty diff for that cycle, whereas filtering on a stale/odd
        # pkg_status silently skipped VDOMs that did have pending changes.
        from app.app_logger import app_log

        pkg_vdoms: dict[str, list[str]] = {}
        for vname in vdom_names:
            info = self.get_package_info(adom, device, vname)
            pname = info.get("pkg_name", "")
            app_log(
                "INFO",
                "fmg_client",
                f"install_preview pkg_info: adom={adom} device={device} "
                f"vdom={vname} pkg_name={pname!r} pkg_status={info.get('pkg_status', '')!r}",
            )
            if pname:
                pkg_vdoms.setdefault(pname, []).append(vname)

        def _exec(url: str, data: dict) -> dict:
            body = {
                "id": self._next_id(),
                "method": "exec",
                "params": [{"url": url, "data": data}],
            }
            if self.session:
                body["session"] = self.session
            resp = self._post(body)
            result = resp.get("result", [{}])[0]
            if result.get("status", {}).get("code", -1) != 0:
                raise FMGError(f"FMG error on {url}: {result.get('status')}")
            return result.get("data", {})

        def _poll(taskid: int, label: str) -> None:
            deadline = time.time() + PREVIEW_TIMEOUT_SECS
            while time.time() < deadline:
                poll_body = {
                    "id": self._next_id(),
                    "method": "get",
                    "params": [{"url": f"/task/task/{taskid}"}],
                }
                if self.session:
                    poll_body["session"] = self.session
                poll_resp = self._post(poll_body)
                poll_result = poll_resp.get("result", [{}])[0]
                task_data = poll_result.get("data", [])
                if isinstance(task_data, list) and task_data:
                    task_data = task_data[0]
                if isinstance(task_data, dict):
                    percent = task_data.get("percent", 0)
                    num_err = task_data.get("num_err", 0)
                    if percent >= 100:
                        if num_err:
                            lines = task_data.get("line") or []
                            detail = ""
                            if isinstance(lines, list) and lines:
                                failed = next(
                                    (
                                        ln
                                        for ln in lines
                                        if isinstance(ln, dict) and ln.get("err")
                                    ),
                                    lines[0] if isinstance(lines[0], dict) else {},
                                )
                                detail = failed.get("detail", "")
                            app_log(
                                "WARN",
                                "fmg_client",
                                f"install_preview task_failed: task={taskid} "
                                f"device={device} label={label} "
                                f"lines={[ln for ln in lines if isinstance(ln, dict)]!r}"[
                                    :1500
                                ],
                            )
                            # FMG reports num_err > 0 with "Copy to device done" on
                            # certain firmware combinations when the preview was
                            # successfully applied to the device — not a real failure.
                            if detail.strip().lower() == "copy to device done":
                                return
                            raise FMGError(
                                f"{label} task {taskid} for {device} failed"
                                f"{f': {detail}' if detail else ''}"
                            )
                        return
                time.sleep(2)
            raise FMGError(
                f"{label} task {taskid} for {device} timed out after {PREVIEW_TIMEOUT_SECS}s "
                "(the FortiManager may be busy with another operation; "
                "raise FMG_PREVIEW_TIMEOUT_SECS if this recurs)"
            )

        # If no packages need staging the device has nothing pending.
        if not pkg_vdoms:
            return ""

        def _fetch_result(
            stage_taskid: int, preview_taskid: int, pkg_scope: list
        ) -> str:
            """Fetch preview/result for this device.

            Try the install/preview task's own ID first (confirmed working on
            FMG 7.4.10). On FMG 7.6.7 that returns "No preview result" — fall
            back to the STAGE task's ID, which is what FMG 7.6.7's GUI uses
            (confirmed by capturing its JSON-RPC traffic).
            """
            for taskid in dict.fromkeys([preview_taskid, stage_taskid]):
                try:
                    result_data = _exec(
                        "/securityconsole/preview/result",
                        {"adom": adom, "scope": pkg_scope, "preview_taskid": taskid},
                    )
                except FMGError as _res_err:
                    app_log(
                        "INFO",
                        "fmg_client",
                        f"install_preview result_error: adom={adom} "
                        f"device={device} taskid={taskid} reason={_res_err}",
                    )
                    continue
                message = result_data.get("message", "")
                if not message:
                    app_log(
                        "INFO",
                        "fmg_client",
                        f"install_preview result_empty_message: adom={adom} "
                        f"device={device} taskid={taskid}",
                    )
                    continue
                try:
                    entries = json.loads(message)
                except (ValueError, TypeError):
                    # Raw text diff (non-JSON response from some FMG builds)
                    return message
                if not isinstance(entries, list):
                    continue
                # Collect ALL entries matching this device — some FMG builds
                # return one entry per package rather than one per device.
                entry_names = [
                    e.get("name", "") for e in entries if isinstance(e, dict)
                ]
                app_log(
                    "INFO",
                    "fmg_client",
                    f"install_preview result: adom={adom} device={device} "
                    f"taskid={taskid} entry_names={entry_names}",
                )
                parts = []
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    if entry.get("name", "").lower() != device.lower():
                        continue
                    r = entry.get("result", "")
                    app_log(
                        "INFO",
                        "fmg_client",
                        f"install_preview entry: adom={adom} device={device} "
                        f"taskid={taskid} result_len={len(r)} "
                        f"head={r.strip()[:60]!r}",
                    )
                    if r.strip() and r.strip() != "=== No preview result ===":
                        parts.append(r)
                if parts:
                    # Record which task id actually carried the diff. 7.4.x
                    # answers on the preview task; 7.6.7 and 8.0.2 only on the
                    # stage task — this makes a future FMG change easy to spot.
                    app_log(
                        "INFO",
                        "fmg_client",
                        f"install_preview diff_source="
                        f"{'preview_task' if taskid == preview_taskid else 'stage_task'} "
                        f"taskid={taskid} adom={adom} device={device}",
                    )
                    return "\n".join(parts)
            return ""

        # One complete staging cycle per modified package.
        #
        # FMG's install-preview staging lock is ADOM-scoped: each new
        # install/package call REPLACES the previous package's staged context.
        # The old approach staged all packages in a loop then ran one
        # install/preview — only the LAST staged package's diff survived.
        # Fix: run stage → preview → result → cancel for each package so
        # every VDOM's diff is captured independently.
        with _adom_preview_lock(self.base_url, adom):
            raw_parts: list[str] = []
            for pkg_name, pkg_vdom_list in pkg_vdoms.items():
                # Use only the VDOMs assigned to this package — passing all VDOMs
                # in the scope causes FMG to return an empty diff for per-VDOM packages.
                pkg_scope = [{"name": device, "vdom": v} for v in pkg_vdom_list]
                stage_taskid = None
                preview_taskid = None
                try:
                    # Step 1: stage this package for preview
                    try:
                        stage_data = _exec(
                            "/securityconsole/install/package",
                            {
                                "adom": adom,
                                "flags": ["preview"],
                                "scope": pkg_scope,
                                "pkg": pkg_name,
                            },
                        )
                    except FMGError as _stage_err:
                        # RPC rejection — package may have no diff; skip it.
                        app_log(
                            "WARN",
                            "fmg_client",
                            f"install_preview SKIP: adom={adom} device={device} "
                            f"pkg={pkg_name!r} scope_vdoms={pkg_vdom_list} "
                            f"reason={_stage_err}",
                        )
                        continue
                    stage_taskid = stage_data.get("task")
                    if not stage_taskid:
                        app_log(
                            "WARN",
                            "fmg_client",
                            f"install_preview NO_STAGE_TASK: adom={adom} "
                            f"device={device} pkg={pkg_name!r} stage_data={stage_data!r}",
                        )
                        continue
                    _poll(stage_taskid, f"Stage:{pkg_name}")

                    # Step 2: generate preview diff linked to this staging context.
                    # FMG 7.6.7's GUI passes preview_taskid = stage_taskid into
                    # install/preview; without it preview/result returns empty.
                    try:
                        preview_data = _exec(
                            "/securityconsole/install/preview",
                            {
                                "adom": adom,
                                "flags": ["none"],
                                "scope": pkg_scope,
                                "preview_taskid": stage_taskid,
                            },
                        )
                    except FMGError as _prev_err:
                        app_log(
                            "WARN",
                            "fmg_client",
                            f"install_preview PREVIEW_REJECTED: adom={adom} "
                            f"device={device} pkg={pkg_name!r} reason={_prev_err}",
                        )
                        continue
                    preview_taskid = preview_data.get("task")
                    if not preview_taskid:
                        app_log(
                            "WARN",
                            "fmg_client",
                            f"install_preview NO_PREVIEW_TASK: adom={adom} "
                            f"device={device} pkg={pkg_name!r} data={preview_data!r}",
                        )
                        continue
                    _poll(preview_taskid, f"Preview:{pkg_name}")

                    # Step 3: fetch CLI diff text
                    raw = _fetch_result(stage_taskid, preview_taskid, pkg_scope)
                    if raw:
                        raw_parts.append(raw)
                except FMGError as exc:
                    if any(
                        tag in str(exc)
                        for tag in (f"Stage:{pkg_name}", f"Preview:{pkg_name}")
                    ):
                        raise
                    # Unexpected mid-cycle error — skip this package
                finally:
                    # Step 4: cancel ADOM staging lock before next package's cycle.
                    # Must happen even on error so the next staging call gets a
                    # clean context.
                    try:
                        _exec(
                            "/securityconsole/package/cancel/install",
                            {"adom": adom, "scope": pkg_scope},
                        )
                    except Exception:
                        pass

            return "\n".join(raw_parts)

    @contextlib.contextmanager
    def capture_proxy_failures(self):
        """Collect transport-level failures of ``_proxy`` calls made in this thread.

        Yields a list that gains one text per failure: an exception from the
        transport, an FMG RPC error, or a device FMG could not reach ("No tunnel").
        An HTTP 4xx/5xx *from the device* is an answer, not a failure. The
        device getters swallow errors and return ``{}``/``[]``; a caller that
        stores their output (device snapshots) uses this to tell "the device has
        nothing configured" from "we could not ask". Captures nest: an inner
        capture's failures also reach the outer one.
        """
        stack = getattr(self._capture, "stack", None)
        if stack is None:
            stack = self._capture.stack = []
        failures: list[str] = []
        stack.append(failures)
        try:
            yield failures
        finally:
            stack.pop()
            if stack:
                stack[-1].extend(failures)

    def _note_proxy_failure(self, text: str) -> None:
        stack = getattr(self._capture, "stack", None)
        if stack:
            stack[-1].append(text)

    def _proxy(self, adom: str, device: str, resource: str) -> dict:
        body = {
            "id": self._next_id(),
            "method": "exec",
            "params": [
                {
                    "url": "/sys/proxy/json",
                    "data": {
                        "action": "get",
                        "resource": resource,
                        "target": [f"adom/{adom}/device/{device}"],
                    },
                }
            ],
        }
        if self.session:
            body["session"] = self.session
        try:
            data = self._post(body)
        except Exception as exc:
            self._note_proxy_failure(f"{type(exc).__name__}: {exc}")
            raise
        result = data.get("result", [{}])[0]
        rpc_code = result.get("status", {}).get("code", -1)
        raw = result.get("data", {})
        if rpc_code != 0:
            self._note_proxy_failure(
                f"FMG RPC error {rpc_code}: {result.get('status', {}).get('message', '')}"
            )

        # FMG proxy envelope:
        #   result[0].data → list of per-device dicts
        #   each dict has: { "response": { "http_status": 200, "results": <actual data> }, ... }
        # We need to unwrap two layers: data[0] → .response → .results
        http_status = 200
        payload = {}

        # Step 1: get the per-device dict (first element of the list, or the dict itself)
        if isinstance(raw, list) and raw:
            device_wrapper = raw[0] if isinstance(raw[0], dict) else {}
        elif isinstance(raw, dict):
            device_wrapper = raw
        else:
            device_wrapper = {}

        # Step 1b: FMG could not reach the device at all (e.g. "No tunnel 80" when
        # the FGFM tunnel is down). The RPC itself still reports success; the
        # failure lives in the wrapper's own ``status`` and there is NO ``response``.
        # Treat that as an error — never hand the wrapper back as device data.
        wrapper_status = device_wrapper.get("status")
        if (
            isinstance(wrapper_status, dict)
            and wrapper_status.get("code", 0) != 0
            and "response" not in device_wrapper
        ):
            self._note_proxy_failure(
                f"device unreachable via FMG ({wrapper_status.get('code')}): "
                f"{str(wrapper_status.get('message', '')).strip()}"
            )
            return {
                "rpc_code": rpc_code,
                "http_status": 502,
                "payload": {},
                "proxy_error": {
                    "code": wrapper_status.get("code"),
                    "message": str(wrapper_status.get("message", "")).strip(),
                },
            }

        # Step 2: pull http_status from the wrapper (before diving into response)
        http_status = int(
            device_wrapper.get(
                "http_status", device_wrapper.get("http_status_code", 200)
            )
        )

        # Step 3: unwrap .response — may be a dict or a JSON-encoded string
        response = device_wrapper.get("response", device_wrapper)
        if isinstance(response, str):
            try:
                import json as _json

                response = _json.loads(response)
            except Exception:
                response = {}
        if isinstance(response, dict):
            http_status = int(response.get("http_status", http_status))
            payload = response.get("results", response)
        else:
            payload = response

        # A device answering 4xx/5xx to a config read (e.g. 403 for the API admin
        # profile, 500 when busy) has not told us its configuration: record it so
        # a snapshot never stores the error body as the config. Only a missing HA
        # status (404 on a standalone unit) is a legitimate "not configured".
        if http_status >= 400 and not (
            http_status == 404 and "system/ha-status" in resource
        ):
            self._note_proxy_failure(f"device HTTP {http_status} for {resource}")

        return {"rpc_code": rpc_code, "http_status": http_status, "payload": payload}

    def get_device_proxy_error(self, adom: str, device_name: str) -> dict | None:
        """Probe whether FMG can currently reach ``device_name`` through its proxy.

        Returns None when the device answers, else ``{"code", "message"}`` from
        FMG (e.g. ``"... error: No tunnel 80."``). Never raises.
        """
        try:
            r = self._proxy(adom, device_name, "/api/v2/monitor/system/status")
        except Exception as exc:
            return {"code": getattr(exc, "code", None), "message": str(exc)}
        return r.get("proxy_error")

    def get_device(self, adom: str, device_name: str) -> dict:
        """Fetch a single device record from FMG's dvmdb — authoritative for inventory fields."""
        data = self._get(f"/dvmdb/adom/{adom}/device/{device_name}")
        if isinstance(data, list) and data:
            return data[0]
        if isinstance(data, dict):
            return data
        return {}

    def get_device_vdoms(self, adom: str, device_name: str) -> list:
        """Return the list of VDOMs for a device from dvmdb (empty list when not in VDOM mode)."""
        try:
            data = self._get(f"/dvmdb/adom/{adom}/device/{device_name}/vdom")
            if isinstance(data, list):
                return data
            return []
        except Exception:
            return []

    def get_adom_revisions(self, adom: str) -> list:
        """Return the ADOM's device-config revision history from dvmdb.

        Confirmed live against a real FMG-VM64-KVM (v7.6.7-build3737) on
        2026-09-11 — GET /dvmdb/adom/<adom>/revision returns one entry per
        device-config snapshot, e.g.:
            {"oid": 182, "version": 1,
             "name": "FortiWiFi-71G-New_2026-08-27-07-03-18-PDT",
             "desc": "", "created_by": "adminakw",
             "created_time": 1787839429, "locked": 0}
        This is a per-ADOM resource (one call covers every device in that
        ADOM), NOT a per-device path — /dvmdb/adom/<adom>/device/<name>/revision
        does not exist (confirmed: returns status code -3, "Object does not
        exist"). "name" embeds the device name as a literal prefix followed
        by "-" (see get_device_last_revision()). Only one real revision was
        observed in the lab (a single device, single snapshot) — the prefix
        convention is inferred from that one sample and not cross-checked
        against multiple revision-creation reasons (e.g. a later re-backup
        vs. an initial "New" snapshot); revisit if a real fleet run ever
        shows a "name" that doesn't match this shape.
        """
        return self._get(f"/dvmdb/adom/{adom}/revision") or []

    def get_device_last_revision(self, adom: str, device: str) -> dict | None:
        """Return the most recent config-revision record for one device, or
        None if the device has never been backed up (not merely stale).

        Matches by requiring the revision's "name" to start with
        "<device>-" — see get_adom_revisions() for the confirmed shape and
        its one-sample caveat.
        """
        revisions = self.get_adom_revisions(adom)
        prefix = f"{device}-"
        matches = [
            r
            for r in revisions
            if isinstance(r, dict) and str(r.get("name", "")).startswith(prefix)
        ]
        if not matches:
            return None
        return max(matches, key=lambda r: r.get("created_time") or 0)

    def get_package_info(self, adom: str, device: str, vdom: str = "root") -> dict:
        """Return policy package info for a device/vdom.

        Calls /pm/config/adom/{adom}/_package/status/{device}/{vdom}.
        Response fields (confirmed against FMG 7.4.x, extended for 7.6.x):
          "pkg"    — package path string, e.g. "PROD/LMR/Device_Policy" (absent if unassigned)
          "status" — plain string: "installed" | "modified" | "conflict" | "unassigned"
                     "conflict" is a 7.6.x value meaning the assigned package differs from
                     what's installed on the device — same install-preview handling as
                     "modified", it just isn't surfaced on 7.4.x.
        Returns {"pkg_name": str, "pkg_status": str} where pkg_status is one of
        "modified", "nomod", or "" (unassigned / error).
        """
        try:
            data = self._get(f"/pm/config/adom/{adom}/_package/status/{device}/{vdom}")
            if not isinstance(data, dict):
                return {"pkg_name": "", "pkg_status": ""}
            pkg_name = data.get("pkg", "")
            raw_status = data.get("status", "")
            if raw_status in ("modified", "conflict"):
                pkg_status = "modified"
            elif raw_status == "installed":
                pkg_status = "nomod"
            else:
                pkg_status = ""  # unassigned or unknown
            return {"pkg_name": pkg_name, "pkg_status": pkg_status}
        except Exception:
            return {"pkg_name": "", "pkg_status": ""}

    def get_package_status(self, adom: str, device: str, vdom: str = "root") -> str:
        """Return the policy package install status string for a device/vdom.

        Returns "modified" if any vdom's package is modified, "nomod" if all
        are installed, or "" if all are unassigned/error.
        """
        return self.get_package_info(adom, device, vdom)["pkg_status"]

    def get_device_pkg_status(self, adom: str, device: str, vdom_names: list) -> str:
        """Check package status across all vdoms — returns "modified" if any are modified.

        Short-circuits on the first "modified" vdom so multi-vdom devices with many
        vdoms don't make unnecessary extra calls once a modified package is found.
        """
        found_nomod = False
        for vname in vdom_names:
            status = self.get_package_info(adom, device, vname)["pkg_status"]
            if status == "modified":
                return "modified"
            if status == "nomod":
                found_nomod = True
        return "nomod" if found_nomod else ""

    def get_policy_packages(self, adom: str, strict: bool = False) -> list:
        """Return all policy packages in an ADOM, recursing into folder subobj lists.

        Each returned dict has 'name' (display name) and 'path' (the slash-joined
        folder/package string needed for API calls, e.g. 'MyFolder/MyPackage').
        ``strict=True`` raises ``FMGError`` instead of returning ``[]`` on failure.
        """
        try:
            data = self._get(f"/pm/pkg/adom/{adom}")
            if not isinstance(data, list):
                if strict and data not in ({}, None):
                    raise FMGError(f"unexpected package list shape for ADOM {adom}")
                return []
            return self._flatten_packages(data, prefix="")
        except Exception as exc:
            if strict:
                raise _as_fmg_error(exc) from exc
            return []

    @staticmethod
    def _flatten_packages(items: list, prefix: str) -> list:
        """Recursively collect pkg-type entries, tracking the folder path."""
        result = []
        for item in items:
            if not isinstance(item, dict):
                continue
            name = item.get("name", "")
            pkg_type = (item.get("type") or "").lower()
            if pkg_type == "folder":
                sub = item.get("subobj") or []
                if isinstance(sub, list):
                    folder_prefix = f"{prefix}{name}/" if name else prefix
                    result.extend(FMGClient._flatten_packages(sub, folder_prefix))
            else:
                result.append({**item, "path": f"{prefix}{name}"})
        return result

    def get_pkg_settings(self, adom: str, pkg_path: str, strict: bool = False) -> dict:
        """Return the 'package settings' dict for a policy package.

        The last component of pkg_path is the package name; the leading parts
        are folder names.  The API path for the package object itself is:
          /pm/pkg/adom/<adom>/<folder1>/<folder2>/.../<pkg_name>
        Returns {} on any error (``strict=True`` raises ``FMGError`` instead).
        """
        try:
            data = self._get(f"/pm/pkg/adom/{adom}/{pkg_path}")
            if isinstance(data, dict) and data:
                return data.get("package settings") or {}
            if isinstance(data, list) and data and isinstance(data[0], dict):
                return data[0].get("package settings") or {}
            if strict:
                raise FMGError(f"package {pkg_path} not found in ADOM {adom}")
        except Exception as exc:
            if strict:
                raise _as_fmg_error(exc) from exc
        return {}

    def get_policies(self, adom: str, pkg_path: str) -> list:
        """Return all firewall policies in a package.

        pkg_path is the slash-joined folder/package path as returned by
        get_policy_packages(), e.g. 'MyFolder/MyPackage' or just 'MyPackage'.

        FMG JSON-RPC caps un-ranged results at 500. We paginate with 1000-row
        windows until we get a short page, guaranteeing all rules are returned
        regardless of package size.
        """
        url = f"/pm/config/adom/{adom}/pkg/{pkg_path}/firewall/policy"
        all_policies: list = []
        page_size = 1000
        offset = 0
        while True:
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [{"url": url, "range": [offset, page_size]}],
            }
            if self.session:
                body["session"] = self.session
            data = self._post(body)
            result = data.get("result", [{}])[0]
            if result.get("status", {}).get("code", -1) != 0:
                raise FMGError(f"FMG error on {url}: {result.get('status')}")
            page = result.get("data", [])
            if not isinstance(page, list):
                break
            all_policies.extend(page)
            if len(page) < page_size:
                break
            offset += page_size
        return all_policies

    def get_global_header_footer_policies(self, adom: str) -> dict:
        """Return ADOM-level global header and footer policies.

        NOTE: The FMG JSON-RPC path for global header/footer policies varies by
        FMG version and global policy package name. This implementation uses the
        standard 'default' package path and returns empty lists on any error.
        Verify the path against your FMG instance before enabling
        include_global_policies in production.
        """
        result: dict = {"header": [], "footer": []}
        for kind, segment in [
            ("header", "global header policy"),
            ("footer", "global footer policy"),
        ]:
            try:
                url = f"/pm/config/adom/{adom}/pkg/default/{segment}"
                body = {
                    "id": self._next_id(),
                    "method": "get",
                    "params": [{"url": url, "range": [0, 1000]}],
                }
                if self.session:
                    body["session"] = self.session
                data = self._post(body)
                r = data.get("result", [{}])[0]
                if r.get("status", {}).get("code", -1) == 0:
                    page = r.get("data") or []
                    if isinstance(page, list):
                        result[kind] = page
            except Exception as exc:
                warnings.warn(
                    f"get_global_header_footer_policies {kind} for {adom}: {exc}",
                    stacklevel=2,
                )
        return result

    def get_pblock_policies(
        self, adom: str, block_name: str, strict: bool = False
    ) -> list:
        """Return firewall policies from a policy block (pblock) in an ADOM.

        FMG 7.2+ stores policy blocks under:
          /pm/config/adom/<adom>/pblock/<block_name>/firewall/policy

        Returns [] if the block doesn't exist or is inaccessible; with
        strict=True an FMG error status raises FMGError instead.
        """
        url = f"/pm/config/adom/{adom}/pblock/{block_name}/firewall/policy"
        all_policies: list = []
        page_size = 1000
        offset = 0
        while True:
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [{"url": url, "range": [offset, page_size]}],
            }
            if self.session:
                body["session"] = self.session
            data = self._post(body)
            result = data.get("result", [{}])[0]
            if result.get("status", {}).get("code", -1) != 0:
                if strict:
                    raise FMGError(f"FMG error on {url}: {result.get('status')}")
                return []
            page = result.get("data", [])
            if not isinstance(page, list):
                break
            all_policies.extend(page)
            if len(page) < page_size:
                break
            offset += page_size
        return all_policies

    def get_live_policy_hits(
        self, adom: str, device_name: str, vdom: str = "root"
    ) -> dict:
        """Return live per-policy hit counts from the device via FMG proxy.

        FMG's stored _hitcount is updated only when FMG syncs stats from the
        device (which may be infrequent or never).  This method queries the
        FortiGate's monitor API directly through FMG's proxy so hit counts are
        always current regardless of FMG sync state.

        Returns {policyid (int): hit_count (int)}.  Returns {} on any error so
        callers can fall back to FMG-cached values gracefully.
        """
        try:
            r = self._proxy(
                adom, device_name, f"/api/v2/monitor/firewall/policy?vdom={vdom}"
            )
            payload = r.get("payload", [])
            if not isinstance(payload, list):
                return {}
            result: dict = {}
            for entry in payload:
                if not isinstance(entry, dict):
                    continue
                pid = entry.get("policyid") or entry.get("id")
                if pid is None:
                    continue
                # FortiOS REST API uses "hit_count" on the monitor endpoint
                hit = entry.get("hit_count")
                if hit is None:
                    hit = entry.get("hitcount", 0)
                result[int(pid)] = int(hit) if hit is not None else 0
            return result
        except Exception:
            return {}

    def get_policy_count(self, adom: str, pkg_path: str) -> int:
        """Return the number of firewall policies in a package without fetching full objects."""
        try:
            # Use fields param to minimise payload — we only need the count
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [
                    {
                        "url": f"/pm/config/adom/{adom}/pkg/{pkg_path}/firewall/policy",
                        "fields": ["policyid"],
                    }
                ],
            }
            if self.session:
                body["session"] = self.session
            data = self._post(body)
            result = data.get("result", [{}])[0]
            if result.get("status", {}).get("code", -1) != 0:
                return 0
            policies = result.get("data", [])
            return len(policies) if isinstance(policies, list) else 0
        except Exception:
            return 0

    def get_pkg_scope_members(
        self, adom: str, pkg_path: str, strict: bool = False
    ) -> list:
        """Return the list of devices/groups this policy package is installed on.

        Each entry is typically {"name": "FW01", "vdom": "root"}.
        Returns [] on error or when the package has no explicit scope
        (``strict=True`` raises ``FMGError`` on error or a missing package).
        """
        try:
            data = self._get(f"/pm/pkg/adom/{adom}/{pkg_path}")
            if isinstance(data, list) and data:
                data = data[0]
            if not isinstance(data, dict) or (strict and not data):
                if strict:
                    raise FMGError(f"package {pkg_path} not found in ADOM {adom}")
                return []
            scope = data.get("scope member") or data.get("scope_member") or []
            if isinstance(scope, list):
                return scope
            return []
        except Exception as exc:
            if strict:
                raise _as_fmg_error(exc) from exc
            return []

    def get_device_group_names(self, adom: str) -> set[str]:
        """Return the set of device group names in an ADOM.

        Single API call — does not fetch member lists.
        Returns empty set on error.
        """
        try:
            data = self._get(f"/dvmdb/adom/{adom}/group")
            if not isinstance(data, list):
                return set()
            return {g["name"] for g in data if isinstance(g, dict) and g.get("name")}
        except Exception:
            return set()

    def get_device_group_members(self, adom: str, group_name: str) -> list[str]:
        """Return device names that belong to a FMG device group.

        FMG requires option=['object member'] to include the sub-table inline;
        the /object member path suffix does not work for dvmdb device groups.
        Returns [] on error or when the name is not a group.
        """
        try:
            url = f"/dvmdb/adom/{adom}/group/{group_name}"
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [{"url": url, "option": ["object member"]}],
            }
            if self.session:
                body["session"] = self.session
            resp = self._post(body)
            data = resp.get("result", [{}])[0].get("data") or {}
            if isinstance(data, list) and data:
                data = data[0]
            members = data.get("object member") or [] if isinstance(data, dict) else []
            return [
                m.get("name", "")
                for m in members
                if isinstance(m, dict) and m.get("name")
            ]
        except Exception:
            return []

    def get_device_policy_package(self, adom: str, device_name: str) -> list[dict]:
        """Return policy packages installed on a device.

        Uses the scope member list already embedded in each package dict returned by
        get_policy_packages(). Scope members may be individual devices OR device groups.

        Strategy (avoids O(N) per-scope-member API calls):
        1. Collect unmatched scope member names — no API calls.
        2. Fetch all group names in one call and intersect — isolates names that are
           actual groups AND appear in scope members (typically 0-2).
        3. Fetch member lists only for that small intersection.
        Returns a list of {"name": pkg_name, "vdom": vdom} dicts; [] if none found.
        """
        try:
            packages = self.get_policy_packages(adom)
            device_lower = device_name.lower()

            # Pass 1 — collect scope member names that don't match the device directly.
            unmatched: set[str] = set()
            for pkg in packages:
                scope = pkg.get("scope member") or pkg.get("scope_member") or []
                for m in scope:
                    if isinstance(m, dict):
                        n = m.get("name", "")
                        if n and n.lower() != device_lower:
                            unmatched.add(n)

            # Pass 2 — resolve members only for unmatched names that are real groups.
            group_members: dict[str, list[str]] = {}
            if unmatched:
                known_groups = self.get_device_group_names(adom)  # 1 API call
                for grp in unmatched & known_groups:  # typically 0-2 names
                    group_members[grp] = self.get_device_group_members(adom, grp)

            # Pass 3 — match packages.
            matched = []
            for pkg in packages:
                scope = pkg.get("scope member") or pkg.get("scope_member") or []
                if not isinstance(scope, list):
                    continue
                for m in scope:
                    if not isinstance(m, dict):
                        continue
                    name = m.get("name", "")
                    if name.lower() == device_lower:
                        matched.append({"name": pkg["name"], "vdom": m.get("vdom", "")})
                        break
                    if any(
                        gm.lower() == device_lower for gm in group_members.get(name, [])
                    ):
                        matched.append({"name": pkg["name"], "vdom": m.get("vdom", "")})
                        break
            return matched
        except Exception:
            return []

    def get_device_interfaces(self, adom: str, device_name: str) -> list:
        """Return interface list from live device via FMG proxy (root VDOM only)."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/monitor/system/interface?vdom=root"
            )
            payload = r.get("payload", {})
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_interfaces_all_vdoms(self, adom: str, device_name: str) -> list:
        """Return all interfaces across every VDOM using the CMDB endpoint (vdom=*).

        CMDB returns a flat list; each entry has 'vdom', 'name', 'ip', 'type',
        'allowaccess' (space-separated string), and 'status'.  VLAN and
        sub-interfaces are included because the CMDB covers all interface types.
        """
        try:
            r = self._proxy(adom, device_name, "/api/v2/cmdb/system/interface?vdom=*")
            payload = r.get("payload", {})
            # vdom=* wraps each vdom's results in [{vdom: ..., results: [...]}, ...]
            if isinstance(payload, list):
                # Could be either the flat list or the vdom-envelope list
                if payload and isinstance(payload[0], dict) and "results" in payload[0]:
                    flat = []
                    seen: set[tuple[str, str]] = set()
                    for item in payload:
                        vname = item.get("vdom", "root")
                        results = item.get("results", [])
                        if isinstance(results, list):
                            for iface in results:
                                if isinstance(iface, dict):
                                    iface.setdefault("vdom", vname)
                                    # Deduplicate by (name, vdom) so the same
                                    # physical interface can appear in multiple
                                    # VDOMs but each (name, vdom) pair is listed
                                    # only once.
                                    iname = iface.get("name", "")
                                    ivdom = iface.get("vdom", vname)
                                    key = (iname, ivdom)
                                    if iname and key not in seen:
                                        seen.add(key)
                                        flat.append(iface)
                    return flat
                return [i for i in payload if isinstance(i, dict)]
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_routes(self, adom: str, device_name: str) -> list:
        """Return IPv4 routing table from live device via FMG proxy."""
        try:
            r = self._proxy(adom, device_name, "/api/v2/monitor/router/ipv4?vdom=root")
            payload = r.get("payload", [])
            return payload if isinstance(payload, list) else []
        except Exception:
            return []

    def get_device_routes_all_vdoms(self, adom: str, device_name: str) -> list:
        """Return IPv4 routing table across all VDOMs via FMG proxy.

        The vdom=* envelope returns [{vdom: ..., results: [...]}, ...]; we
        flatten it so callers get a single list of route dicts identical to
        what get_device_routes() returns for the root VDOM.
        """
        try:
            r = self._proxy(adom, device_name, "/api/v2/monitor/router/ipv4?vdom=*")
            payload = r.get("payload", [])
            if isinstance(payload, list):
                if payload and isinstance(payload[0], dict) and "results" in payload[0]:
                    flat = []
                    for item in payload:
                        results = item.get("results", [])
                        if isinstance(results, list):
                            flat.extend(r for r in results if isinstance(r, dict))
                    return flat
                return [r for r in payload if isinstance(r, dict)]
            return []
        except Exception:
            return []

    def _proxy_strict_list(
        self, adom: str, device_name: str, resource: str, dedupe_by_name: bool = False
    ) -> list:
        """Proxy GET that raises FMGError on any RPC/HTTP/shape failure.

        Returns a flat list of dicts; entries from a ``vdom=*`` envelope
        (``[{vdom, results: [...]}]``) are tagged with their VDOM name.
        """
        r = self._proxy(adom, device_name, resource)
        if r.get("rpc_code", 0) != 0:
            raise FMGError(f"{device_name}: FMG proxy error (code {r['rpc_code']})")
        if int(r.get("http_status", 200)) >= 400:
            raise FMGError(f"{device_name}: device returned HTTP {r['http_status']}")
        payload = r.get("payload")
        if not isinstance(payload, list):
            raise FMGError(f"{device_name}: unexpected payload from {resource}")
        flat: list = []
        seen: set = set()

        def _add(entry: dict) -> None:
            if dedupe_by_name:
                key = (entry.get("name", ""), entry.get("vdom", "root"))
                if key in seen:
                    return
                seen.add(key)
            flat.append(entry)

        for item in payload:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("results"), list):
                vdom = item.get("vdom", "root")
                for entry in item["results"]:
                    if isinstance(entry, dict):
                        entry.setdefault("vdom", vdom)
                        _add(entry)
            else:
                item.setdefault("vdom", "root")
                _add(item)
        return flat

    def get_device_interfaces_strict(self, adom: str, device_name: str) -> list:
        """All-VDOM CMDB interfaces (incl. secondaryip); raises FMGError on failure."""
        return self._proxy_strict_list(
            adom,
            device_name,
            "/api/v2/cmdb/system/interface?vdom=*",
            dedupe_by_name=True,
        )

    def get_device_routes_strict(self, adom: str, device_name: str) -> list:
        """All-VDOM IPv4 routing table, each route tagged with ``vdom``; raises FMGError."""
        return self._proxy_strict_list(
            adom, device_name, "/api/v2/monitor/router/ipv4?vdom=*"
        )

    # Network Diagram live mode: link state of every interface, all VDOMs.
    # include_vlan / include_aggregate ask FortiOS 6.4+ to list those too;
    # older builds ignore the parameters and list physical ports only.
    LINK_STATUS_RESOURCE = (
        "/api/v2/monitor/system/interface?vdom=*"
        "&include_vlan=true&include_aggregate=true"
    )
    IPSEC_STATUS_RESOURCE = "/api/v2/monitor/vpn/ipsec?vdom=*"

    def get_device_link_status(self, adom: str, device_name: str) -> dict:
        """Live link state per interface: ``{name: {"link": bool, "vdom", "speed"}}``.

        Reads the FortiGate's monitor API through FMG's proxy (all VDOMs).
        Raises FMGError when FMG or the device refuses, the device is not
        reachable, or the answer has an unexpected shape, so the Network Diagram
        can tell "link down" apart from "couldn't ask".
        """
        r = self._proxy(adom, device_name, self.LINK_STATUS_RESOURCE)
        if r.get("proxy_error"):
            raise FMGError(
                f"{device_name}: not reachable through FMG "
                f"({r['proxy_error'].get('message') or r['proxy_error'].get('code')})"
            )
        if r.get("rpc_code", 0) != 0:
            raise FMGError(f"{device_name}: FMG proxy error (code {r['rpc_code']})")
        if int(r.get("http_status", 200)) >= 400:
            raise FMGError(f"{device_name}: device returned HTTP {r['http_status']}")
        payload = r.get("payload")
        # vdom=* answers [{vdom, results: {name: {...}}}]; one VDOM answers {name: {...}}.
        if isinstance(payload, dict):
            chunks = [("root", payload)]
        elif isinstance(payload, list):
            chunks = [
                (str(item.get("vdom") or "root"), item.get("results"))
                for item in payload
                if isinstance(item, dict)
            ]
        else:
            raise FMGError(f"{device_name}: unexpected interface status payload")
        out: dict = {}
        for vdom, results in chunks:
            if isinstance(results, dict):
                rows = list(results.values())
            elif isinstance(results, list):
                rows = results
            else:
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("name") or row.get("id") or "")
                if not name or "link" not in row:
                    continue
                out[name] = {
                    "link": bool(row.get("link")),
                    "vdom": vdom,
                    "speed": row.get("speed"),
                }
        return out

    def get_device_monitor_strict(self, adom: str, device_name: str, resource: str):
        """One FortiOS REST answer through FMG's proxy, as the device sent it.

        Raises FMGError when FMG or the device refuses or the device can't be
        reached, so a caller can tell "zero" apart from "couldn't ask". Used by
        the Network Diagram details card.
        """
        r = self._proxy(adom, device_name, resource)
        if r.get("proxy_error"):
            raise FMGError(
                f"{device_name}: not reachable through FMG "
                f"({r['proxy_error'].get('message') or r['proxy_error'].get('code')})"
            )
        if r.get("rpc_code", 0) != 0:
            raise FMGError(f"{device_name}: FMG proxy error (code {r['rpc_code']})")
        if int(r.get("http_status", 200)) >= 400:
            raise FMGError(f"{device_name}: device returned HTTP {r['http_status']}")
        return r.get("payload")

    def get_device_monitor_list(
        self, adom: str, device_name: str, resource: str
    ) -> list:
        """Like ``get_device_monitor_strict`` for list answers, flattened across
        a ``vdom=*`` envelope with each entry tagged by its VDOM."""
        return self._proxy_strict_list(adom, device_name, resource)

    def get_device_ipsec_status(self, adom: str, device_name: str) -> list:
        """Live IPsec tunnels (all VDOMs) from the monitor API; raises FMGError."""
        return self._proxy_strict_list(adom, device_name, self.IPSEC_STATUS_RESOURCE)

    def get_device_ntp(self, adom: str, device_name: str) -> dict:
        """Return NTP configuration from the device via FMG proxy.

        Returns the raw CMDB dict for system/ntp (keys: ntpsync, type,
        ntpserver list, etc.), or an empty dict on failure.
        """
        try:
            r = self._proxy(adom, device_name, "/api/v2/cmdb/system/ntp?vdom=root")
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_syslog(self, adom: str, device_name: str) -> list:
        """Return all enabled remote syslog servers configured on the device.

        FortiOS supports up to 4 syslog profiles (syslogd … syslogd4).  Each
        enabled profile is returned as a dict with at least ``server`` and
        ``status`` keys.  Disabled or unreachable profiles are omitted.
        """
        profiles = [
            "/api/v2/cmdb/log.syslogd/setting?vdom=root",
            "/api/v2/cmdb/log.syslogd2/setting?vdom=root",
            "/api/v2/cmdb/log.syslogd3/setting?vdom=root",
            "/api/v2/cmdb/log.syslogd4/setting?vdom=root",
        ]
        servers: list[dict] = []
        for resource in profiles:
            try:
                r = self._proxy(adom, device_name, resource)
                payload = r.get("payload", {})
                if isinstance(payload, list) and payload:
                    cfg = payload[0] if isinstance(payload[0], dict) else {}
                elif isinstance(payload, dict):
                    cfg = payload
                else:
                    continue
                if cfg.get("status") == "enable" and cfg.get("server"):
                    servers.append(cfg)
            except Exception:
                continue
        return servers

    def _get_paged(self, url: str, page_size: int = 1000, strict: bool = False) -> list:
        """Paginated GET for endpoints that may return large lists.

        Sends range=[offset, page_size] until a short page is returned.
        Uses a per-request timeout of 120 s to handle large ADOM object lists
        that exceed the default 30 s window.
        """
        all_items: list = []
        offset = 0
        while True:
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [{"url": url, "range": [offset, page_size]}],
            }
            if self.session:
                body["session"] = self.session
            data = self._post(body, timeout=120)
            result = data.get("result", [{}])[0]
            if result.get("status", {}).get("code", -1) != 0:
                raise FMGError(
                    f"FMG error on {url}: {result.get('status')}",
                    code=result.get("status", {}).get("code"),
                )
            page = result.get("data", [])
            if not isinstance(page, list):
                if strict and page not in (None, {}):
                    raise FMGError(f"unexpected data shape from {url}")
                break
            all_items.extend(page)
            if len(page) < page_size:
                break
            offset += page_size
        return all_items

    def get_objects(
        self, adom: str, kind: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Firewall objects of one *kind* (see ``_OBJECT_PATHS``) for an ADOM.

        ``scope`` is ``local`` (the ADOM), ``global`` (the shared database) or
        ``all`` (local then global). Services have no global pool. By default a
        failed read is swallowed and contributes nothing; with ``strict=True`` any
        FMG error, exception or unexpected shape raises ``FMGError`` so a caller
        that stores the result can tell "empty" from "failed".
        """
        results: list = []
        for url in _object_urls(adom, kind, scope):
            try:
                if kind in ("service", "svcgrp") and not strict:
                    data = self._get(url)  # legacy: single un-paged read
                    results.extend(data if isinstance(data, list) else [])
                else:
                    # The default path calls _get_paged exactly as before (callers and
                    # tests patch it with a one-argument function).
                    results.extend(
                        self._get_paged(url, strict=True)
                        if strict
                        else self._get_paged(url)
                    )
            except Exception as exc:
                if strict:
                    raise _as_fmg_error(exc) from exc
        return results

    def get_address_objects(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return firewall address objects filtered by scope: 'local', 'global', or 'all'."""
        return self.get_objects(adom, "address", scope, strict)

    def get_address_groups(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return firewall address groups filtered by scope: 'local', 'global', or 'all'."""
        return self.get_objects(adom, "addrgrp", scope, strict)

    def get_service_objects(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return all custom service objects in an ADOM (services have no global pool)."""
        return self.get_objects(adom, "service", scope, strict)

    def get_service_groups(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return all service groups in an ADOM (service groups have no global pool)."""
        return self.get_objects(adom, "svcgrp", scope, strict)

    def get_vip_objects(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return firewall VIP objects: the ADOM's, the global database's, or both."""
        return self.get_objects(adom, "vip", scope, strict)

    def get_ippool_objects(
        self, adom: str, scope: str = "all", strict: bool = False
    ) -> list:
        """Return firewall IP pool objects: the ADOM's, the global database's, or both."""
        return self.get_objects(adom, "ippool", scope, strict)

    def _get_verbose(self, url: str):
        """GET with ``verbose: 1`` so FMG returns enum values as names, not ints."""
        body = {
            "id": self._next_id(),
            "method": "get",
            "params": [{"url": url, "verbose": 1}],
        }
        if self.session:
            body["session"] = self.session
        data = self._post(body)
        result = data.get("result", [{}])[0]
        status = result.get("status", {})
        if status.get("code", -1) != 0:
            raise FMGError(f"FMG error on {url}: {status}", code=status.get("code"))
        return result.get("data")

    def get_device_db_interfaces(self, device: str) -> list:
        """System interfaces (all VDOMs) from FortiManager's device database.

        ``/pm/config/device/<dev>/global/system/interface``: FMG's copy of the
        config, so it answers for an offline FortiGate too. Each entry carries its
        ``vdom``. Raises FMGError on failure (the Network Diagram falls back to the
        live proxy read).
        """
        data = self._get_verbose(f"/pm/config/device/{device}/global/system/interface")
        if data is None:
            return []
        if not isinstance(data, list):
            raise FMGError(f"unexpected interface data for {device}")
        return [d for d in data if isinstance(d, dict)]

    def get_device_db_ipsec_phase1(self, device: str, vdom: str) -> list:
        """IPsec phase1-interface entries of one VDOM from the device database."""
        data = self._get_verbose(
            f"/pm/config/device/{device}/vdom/{vdom}/vpn/ipsec/phase1-interface"
        )
        if not isinstance(data, list):
            return []
        out = []
        for d in data:
            if isinstance(d, dict):
                d = dict(d)
                d.setdefault("vdom", vdom)
                out.append(d)
        return out

    def get_device_db_sdwan_members(self, device: str, vdom: str) -> list:
        """SD-WAN members of one VDOM as ``[{"interface", "zone"}]`` (device database)."""
        data = self._get_verbose(f"/pm/config/device/{device}/vdom/{vdom}/system/sdwan")
        if not isinstance(data, dict):
            return []
        out = []
        for m in data.get("members") or []:
            if not isinstance(m, dict):
                continue
            iface = m.get("interface")
            zone = m.get("zone")
            iface = iface[0] if isinstance(iface, list) and iface else iface
            zone = zone[0] if isinstance(zone, list) and zone else zone
            if iface:
                out.append({"interface": str(iface), "zone": str(zone or "sdwan")})
        return out

    def get_device_vip_objects(self, device: str, vdom: str = "root") -> list:
        """Return VIP objects from a specific device/vdom via the per-device DB path.

        Used by NAT lookup to find VIPs that are installed on a device but are
        not present in the ADOM shared-object database.
        """
        try:
            return self._get_paged(
                f"/pm/config/device/{device}/vdom/{vdom}/firewall/vip"
            )
        except Exception:
            return []

    def get_audit_log(self, hours: int = 24) -> list:
        """Return FortiManager audit log entries from the last ``hours`` hours.

        Returns a list of log entry dicts.  Returns an empty list on any error
        so callers can degrade gracefully if the FMG version doesn't support
        this endpoint.
        """
        since = int(time.time()) - (hours * 3600)
        try:
            body = {
                "id": self._next_id(),
                "method": "get",
                "params": [
                    {
                        "url": "/sys/audit-log",
                        "filter": [["timestamp", ">=", since]],
                        "sortings": [{"timestamp": -1}],
                        "range": [0, 5000],
                    }
                ],
            }
            if self.session:
                body["session"] = self.session
            data = self._post(body)
            result = data.get("result", [{}])[0]
            status = result.get("status", {})
            if status.get("code", -1) != 0:
                self._note_degraded(
                    "get_audit_log",
                    "/sys/audit-log",
                    FMGError(
                        f"FMG error on /sys/audit-log: {status}",
                        code=status.get("code"),
                    ),
                )
                return []
            entries = result.get("data", [])
            return entries if isinstance(entries, list) else []
        except Exception as exc:
            self._note_degraded("get_audit_log", "/sys/audit-log", exc)
            return []

    def get_device_health(self, adom: str, device_name: str) -> dict:
        results = {}
        for ep in PROXY_ENDPOINTS:
            key = ep["key"]
            try:
                r = self._proxy(adom, device_name, ep["resource"])
                results[key] = r
            except Exception as exc:
                results[key] = {
                    "rpc_code": -1,
                    "http_status": 500,
                    "payload": {},
                    "error": str(exc),
                }
        return results

    def stream_device_health(self, adom: str, device_name: str):
        """Yield (index, total, label, key, result) for each proxy endpoint as it completes."""
        total = len(PROXY_ENDPOINTS)
        for i, ep in enumerate(PROXY_ENDPOINTS):
            key = ep["key"]
            label = ep.get("label", key)
            try:
                r = self._proxy(adom, device_name, ep["resource"])
            except Exception as exc:
                r = {
                    "rpc_code": -1,
                    "http_status": 500,
                    "payload": {},
                    "error": str(exc),
                }
            yield i + 1, total, label, key, r

    # ── CIS hardening data fetchers ───────────────────────────────────────────

    def get_device_admins(self, adom: str, device_name: str) -> list:
        """Return admin account list from the device via FMG proxy."""
        try:
            r = self._proxy(adom, device_name, "/api/v2/cmdb/system/admin?vdom=root")
            payload = r.get("payload", [])
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_license_status(
        self, adom: str, device_name: str, vdom: str | None = None
    ) -> dict:
        """Return the raw /api/v2/monitor/license/status proxy payload for
        one device, or {} on any error (including a non-dict payload) —
        callers pass this straight into app.license_status.parse_license_payload(),
        which already treats {} as "unknown" rather than crashing.

        vdom is optional — pass a device's mgt_vdom to retry against that
        VDOM instead of the implicit default (root) when the default call
        returns no payload. Multi-VDOM devices whose management VDOM isn't
        root otherwise come back "Unknown" even though the license data
        exists, just not under root."""
        try:
            path = "/api/v2/monitor/license/status"
            if vdom:
                path += f"?vdom={vdom}"
            r = self._proxy(adom, device_name, path)
            payload = r.get("payload", {})
            return payload if isinstance(payload, dict) else {}
        except Exception:
            return {}

    def get_device_system_global(self, adom: str, device_name: str) -> dict:
        """Return system/global config from the device via FMG proxy."""
        try:
            r = self._proxy(adom, device_name, "/api/v2/cmdb/system/global?vdom=root")
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_password_policy(self, adom: str, device_name: str) -> dict:
        """Return system/password-policy config from the device via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/system/password-policy?vdom=root"
            )
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_log_disk(self, adom: str, device_name: str) -> dict:
        """Return log.disk/setting config from the device via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/log.disk/setting?vdom=root"
            )
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_log_faz(self, adom: str, device_name: str) -> list[dict]:
        """Return all enabled log.fortianalyzer/setting slots (1, 2, 3) from the device."""
        slots = []
        endpoints = [
            "/api/v2/cmdb/log.fortianalyzer/setting?vdom=root",
            "/api/v2/cmdb/log.fortianalyzer2/setting?vdom=root",
            "/api/v2/cmdb/log.fortianalyzer3/setting?vdom=root",
        ]
        for endpoint in endpoints:
            try:
                r = self._proxy(adom, device_name, endpoint)
                payload = r.get("payload", {})
                if isinstance(payload, list) and payload:
                    entry = payload[0] if isinstance(payload[0], dict) else {}
                elif isinstance(payload, dict):
                    entry = payload
                else:
                    entry = {}
                if entry:
                    slots.append(entry)
            except Exception:
                pass
        return slots

    def get_device_dns(self, adom: str, device_name: str) -> dict:
        """Return system/dns config from the device via FMG proxy."""
        try:
            r = self._proxy(adom, device_name, "/api/v2/cmdb/system/dns?vdom=root")
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_snmp_community(self, adom: str, device_name: str) -> list:
        """Return SNMP community list (v1/v2c) from the device via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/system/snmp/community?vdom=root"
            )
            payload = r.get("payload", [])
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_snmp_sysinfo(self, adom: str, device_name: str) -> dict:
        """Return SNMP system info (enabled flag) from the device via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/system/snmp/sysinfo?vdom=root"
            )
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_snmp_users(self, adom: str, device_name: str) -> list:
        """Return SNMPv3 user list from the device via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/system/snmp/user?vdom=root"
            )
            payload = r.get("payload", [])
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_ha_status(self, adom: str, device_name: str) -> dict:
        """Return HA status from the device via FMG proxy (monitor endpoint)."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/monitor/system/ha-status?vdom=root"
            )
            payload = r.get("payload", {})
            if isinstance(payload, list) and payload:
                return payload[0] if isinstance(payload[0], dict) else {}
            if isinstance(payload, dict):
                return payload
            return {}
        except Exception:
            return {}

    def get_device_ipsec_phase1(self, adom: str, device_name: str) -> list:
        """Return vpn.ipsec/phase1-interface config from all VDOMs via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/vpn.ipsec/phase1-interface?vdom=*"
            )
            payload = r.get("payload", [])
            if isinstance(payload, list):
                if payload and isinstance(payload[0], dict) and "results" in payload[0]:
                    flat = []
                    for item in payload:
                        vname = item.get("vdom", "root")
                        for entry in item.get("results", []):
                            if isinstance(entry, dict):
                                entry.setdefault("vdom", vname)
                                flat.append(entry)
                    return flat
                return [i for i in payload if isinstance(i, dict)]
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []

    def get_device_ipsec_phase2(self, adom: str, device_name: str) -> list:
        """Return vpn.ipsec/phase2-interface config from all VDOMs via FMG proxy."""
        try:
            r = self._proxy(
                adom, device_name, "/api/v2/cmdb/vpn.ipsec/phase2-interface?vdom=*"
            )
            payload = r.get("payload", [])
            if isinstance(payload, list):
                if payload and isinstance(payload[0], dict) and "results" in payload[0]:
                    flat = []
                    for item in payload:
                        vname = item.get("vdom", "root")
                        for entry in item.get("results", []):
                            if isinstance(entry, dict):
                                entry.setdefault("vdom", vname)
                                flat.append(entry)
                    return flat
                return [i for i in payload if isinstance(i, dict)]
            if isinstance(payload, dict):
                return list(payload.values())
            return []
        except Exception:
            return []
