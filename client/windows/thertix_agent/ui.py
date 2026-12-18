"""Local web UI (127.0.0.1 only).

Security posture for a local admin surface:
  * binds to the loopback interface, never 0.0.0.0;
  * rejects requests whose Host header is not localhost/127.0.0.1 (blocks DNS
    rebinding from a web page);
  * every state-changing call needs a per-run random token that only the page
    the agent served knows, plus a JSON content type (blocks plain form posts
    from other origins);
  * the ingest token is write-only: the UI can set it, never read it back.
"""
from __future__ import annotations

import json
import mimetypes
import os
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

from . import __version__, config as config_mod
from .auth import AuthError
from .rules import RULES

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webui")


class UiServer:
    def __init__(self, agent, store, quarantine, sync, reputation, cfg: Dict[str, Any],
                 session=None, host: str = "127.0.0.1", port: int = 8787):
        self.agent = agent
        self.store = store
        self.quarantine = quarantine
        self.sync = sync
        self.reputation = reputation
        self.session = session if session is not None else sync.session
        self.cfg = cfg
        self.host = host
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> str:
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self.port = int(self._httpd.server_address[1])
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="ui", daemon=True)
        self._thread.start()
        return self.url()

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()

    def url(self) -> str:
        return "http://%s:%d/" % (self.host, self.port)

    # ------------------------------------------------------------------- payloads
    def state(self) -> Dict[str, Any]:
        counts = self.store.counts()
        return {
            "app": {"name": "Thertix Endpoint Agent", "version": __version__},
            "agent": self.agent.status(),
            "counts": counts,
            "platform": {
                "base_url": (self.cfg.get("platform") or {}).get("base_url", ""),
                "events_table": (self.cfg.get("platform") or {}).get("events_table", "security_events"),
                "publishable_key_present": bool((self.cfg.get("platform") or {}).get("publishable_key")),
                "device_name": (self.cfg.get("platform") or {}).get("device_name", ""),
            },
            "auth": self.session.status(),
            "quarantine_dir": config_mod.quarantine_dir(self.cfg),
            "data_dir": config_mod.app_data_dir(),
            "config_path": config_mod.current_path(),
            "now": time.time(),
            "scan": self.scan_state(),
        }

    def scan_state(self) -> Dict[str, Any]:
        """Everything the Devices & scan view needs in one call."""
        agent_status = self.agent.status()
        return {
            "scanner": agent_status.get("scanner") or {},
            "usb": agent_status.get("usb") or {},
            "report": agent_status.get("report") or {},
            "recent": self.store.kv_get("scan_recent") or [],
            "quarantine_dir": config_mod.quarantine_dir(self.cfg),
        }

    def remember_scan(self, entry: Dict[str, Any]) -> None:
        recent = self.store.kv_get("scan_recent") or []
        recent.insert(0, entry)
        self.store.kv_set("scan_recent", recent[:20])

    def events(self, params: Dict[str, str]) -> Dict[str, Any]:
        limit = min(500, max(1, int(params.get("limit") or 100)))
        severity = params.get("severity") or None
        query = params.get("q") or None
        rows = self.store.list_events(limit=limit, severity=severity, query=query)
        lang = (self.cfg.get("agent") or {}).get("language") or "en"
        for row in rows:
            data = row.get("data") or {}
            row["title_en"] = data.get("title_en") or row["rule_id"]
            row["title_ar"] = data.get("title_ar") or row["title_en"]
            row["title"] = row["title_ar"] if lang.startswith("ar") else row["title_en"]
        return {"events": rows, "count": len(rows)}

    def rules(self) -> Dict[str, Any]:
        detection = self.cfg.get("detection") or {}
        disabled = set(detection.get("disabled_rules") or [])
        overrides = detection.get("severity_overrides") or {}
        items = []
        for rule in RULES:
            items.append({
                "id": rule["id"],
                "category": rule["category"],
                "default_severity": rule["severity"],
                "severity": overrides.get(rule["id"], rule["severity"]),
                "enabled": rule["id"] not in disabled,
                "title_en": rule["title_en"],
                "title_ar": rule["title_ar"],
                "desc_en": rule["desc_en"],
                "desc_ar": rule["desc_ar"],
            })
        return {"rules": items}

    def settings(self) -> Dict[str, Any]:
        view = config_mod.public_view(self.cfg)
        view["reputation_status"] = self.reputation.status()
        view["quarantine_dir"] = config_mod.quarantine_dir(self.cfg)
        view["auth"] = self.session.status()
        return view


def _make_handler(ui: UiServer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ThertixAgent/" + __version__
        sys_version = ""

        # ------------------------------------------------------------- utilities
        def log_message(self, fmt, *args):  # keep the console quiet
            return

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
            return host in ("127.0.0.1", "localhost", "[::1]", "::1")

        def _token_ok(self) -> bool:
            return (self.headers.get("X-Thertix-Token") or "") == ui.token

        def _send_json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: str) -> None:
            try:
                with open(path, "rb") as fh:
                    body = fh.read()
            except OSError:
                self._send_json({"error": "not found"}, 404)
                return
            ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
            if path.endswith(".html"):
                text = body.decode("utf-8")
                inject = "<script>window.__THERTIX__=%s;</script>" % json.dumps({
                    "token": ui.token,
                    "version": __version__,
                    "lang": (ui.cfg.get("agent") or {}).get("language") or "en",
                })
                text = text.replace("<!--THER TIX BOOTSTRAP-->", inject).replace("<!--THERTIX BOOTSTRAP-->", inject)
                body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("javascript") else ""))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return {}
            if length <= 0 or length > 1_000_000:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return {}

        # ------------------------------------------------------------------ GET
        def do_GET(self):
            if not self._host_ok():
                self._send_json({"error": "forbidden host"}, 403)
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            params = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            if path in ("/", "/index.html"):
                self._send_file(os.path.join(WEB_DIR, "index.html"))
                return
            if path in ("/app.js", "/styles.css"):
                self._send_file(os.path.join(WEB_DIR, path.lstrip("/")))
                return
            if path == "/favicon.ico":
                self._send_json({}, 204)
                return
            if path == "/api/state":
                self._send_json(ui.state())
                return
            if path == "/api/events":
                self._send_json(ui.events(params))
                return
            if path == "/api/quarantine":
                self._send_json({"items": ui.quarantine.list()})
                return
            if path == "/api/rules":
                self._send_json(ui.rules())
                return
            if path == "/api/settings":
                self._send_json(ui.settings())
                return
            if path == "/api/scan":
                self._send_json(ui.scan_state())
                return
            if path == "/api/ransomware":
                self._send_json({
                    "guard": ui.agent.ransomware.status(),
                    "recovery": ui.agent.ransomware.recovery_sets(300),
                })
                return
            if path == "/api/usb":
                self._send_json({"usb": ui.agent.usb.status()})
                return
            if path == "/api/health":
                self._send_json({"ok": True, "version": __version__})
                return
            self._send_json({"error": "not found"}, 404)

        # ----------------------------------------------------------------- POST
        def do_POST(self):
            if not self._host_ok() or not self._token_ok():
                self._send_json({"error": "forbidden"}, 403)
                return
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/json" not in ctype:
                self._send_json({"error": "expected application/json"}, 415)
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json()
            try:
                if path == "/api/events/ack":
                    ui.store.set_status(int(body.get("id") or 0), "acknowledged")
                    self._send_json({"ok": True})
                    return
                if path == "/api/quarantine/restore":
                    result = ui.quarantine.restore(int(body.get("id") or 0))
                    self._send_json({"ok": True, "result": result})
                    return
                if path == "/api/rules":
                    detection = ui.cfg.setdefault("detection", {})
                    if "disabled_rules" in body:
                        detection["disabled_rules"] = [str(x) for x in (body.get("disabled_rules") or [])]
                    if "severity_overrides" in body:
                        detection["severity_overrides"] = dict(body.get("severity_overrides") or {})
                    config_mod.save(ui.cfg)
                    self._send_json({"ok": True, "rules": ui.rules()})
                    return
                if path == "/api/settings":
                    self._apply_settings(body)
                    self._send_json({"ok": True, "settings": ui.settings()})
                    return
                if path == "/api/auth/signin":
                    email = str(body.get("email") or "").strip()
                    password = str(body.get("password") or "")
                    if not email or not password:
                        self._send_json({"ok": False, "error": "email and password are required"}, 400)
                        return
                    try:
                        result = ui.session.sign_in(email, password)
                    except AuthError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, 400)
                        return
                    platform = ui.cfg.setdefault("platform", {})
                    platform["auth_email"] = email
                    config_mod.save(ui.cfg)
                    self._send_json({"ok": True, "auth": ui.session.status(), "email": result.get("email", email)})
                    return
                if path == "/api/auth/signout":
                    ui.session.clear()
                    self._send_json({"ok": True, "auth": ui.session.status()})
                    return
                if path == "/api/sync-now":
                    result = ui.sync.flush()
                    self._send_json({"ok": True, "result": result})
                    return
                if path == "/api/test-connection":
                    self._send_json({"ok": True, "result": ui.sync.test_connection()})
                    return
                if path == "/api/scan-now":
                    events = ui.agent.scan_processes() + ui.agent.scan_network() + ui.agent.scan_files()
                    self._send_json({"ok": True, "new_events": len(events)})
                    return
                if path == "/api/scan":
                    target = str(body.get("path") or "").strip()
                    if not target:
                        self._send_json({"ok": False, "error": "path is required"}, 400)
                        return
                    defender = body.get("defender")
                    outcome = ui.agent.scan_path_now(
                        target,
                        use_defender=bool(defender) if defender is not None else None,
                        block=bool(body.get("block")),
                    )
                    if outcome.get("ok"):
                        if outcome.get("kind") == "file":
                            result = outcome["result"]
                            ui.remember_scan({
                                "ts": time.time(), "kind": "file", "target": result["path"],
                                "verdict": result["verdict"], "score": result["score"],
                                "findings": [f.get("id") for f in result.get("findings") or []],
                                "sha256": result.get("sha256"), "layers": result.get("layers") or [],
                            })
                        else:
                            summary = outcome["summary"]
                            ui.remember_scan({
                                "ts": time.time(), "kind": "folder", "target": summary["root"],
                                "verdict": "malicious" if summary["malicious"] else (
                                    "suspicious" if summary["suspicious"] else "clean"),
                                "files_scanned": summary["files_scanned"],
                                "malicious": len(summary["malicious"]),
                                "suspicious": len(summary["suspicious"]),
                                "stopped_early": summary["stopped_early"],
                            })
                    self._send_json(outcome)
                    return
                if path == "/api/usb/scan":
                    root = str(body.get("root") or "").strip()
                    if not root:
                        self._send_json({"ok": False, "error": "root is required"}, 400)
                        return
                    record = ui.agent.scan_usb_now(root)
                    self._send_json({"ok": True, "drive": record})
                    return
                if path == "/api/ransomware/restore":
                    ids = body.get("ids")
                    if ids is not None:
                        ids = [int(x) for x in ids]
                    result = ui.agent.restore_recovery(ids)
                    self._send_json({"ok": True, "result": result})
                    return
                if path == "/api/ransomware/resume":
                    pid = body.get("pid")
                    result = ui.agent.ransomware.resume(int(pid) if pid else None)
                    self._send_json({"ok": True, "result": result})
                    return
                if path == "/api/report/test":
                    reporter = ui.agent.reporter
                    if reporter is None:
                        self._send_json({"ok": False, "result": {"ok": False, "message": "no reporter"}})
                        return
                    self._send_json({"ok": True, "result": reporter.test_connection()})
                    return
                if path == "/api/report/now":
                    reporter = ui.agent.reporter
                    result = reporter.flush() if reporter is not None else {"ok": False, "message": "no reporter"}
                    self._send_json({"ok": True, "result": result})
                    return
                if path == "/api/language":
                    lang = "ar" if str(body.get("lang", "")).lower().startswith("ar") else "en"
                    ui.cfg.setdefault("agent", {})["language"] = lang
                    ui.agent.notifier.lang = lang
                    config_mod.save(ui.cfg)
                    self._send_json({"ok": True, "lang": lang})
                    return
                self._send_json({"error": "not found"}, 404)
            except (KeyError, ValueError, OSError) as exc:
                self._send_json({"error": "%s: %s" % (type(exc).__name__, exc)}, 400)

        def _apply_settings(self, body: Dict[str, Any]) -> None:
            agent_cfg = ui.cfg.setdefault("agent", {})
            platform_cfg = ui.cfg.setdefault("platform", {})
            reputation_cfg = ui.cfg.setdefault("reputation", {})
            for key in ("scan_interval_seconds", "file_scan_interval_seconds", "quarantine_min_severity",
                        "notify_min_severity", "language", "watch_folders", "notify", "ui_port"):
                if key in body:
                    agent_cfg[key] = body[key]
            for key in ("base_url", "publishable_key", "events_table", "device_name",
                        "sync_interval_seconds", "batch_size", "auth_email"):
                if key in body:
                    platform_cfg[key] = body[key]
            for key in ("enabled", "api_key_env", "cache_ttl_hours"):
                if key in body:
                    reputation_cfg[key] = body[key]
            scanner_cfg = ui.cfg.setdefault("scanner", {})
            for key in ("enabled", "use_defender", "block_score", "warn_score", "hash_media",
                        "auto_scan_new_files", "signature_file"):
                if key in body:
                    scanner_cfg[key] = body[key]
            usb_cfg = ui.cfg.setdefault("usb", {})
            for key in ("enabled", "poll_seconds", "auto_scan", "scan_on_start", "block_malicious",
                        "block_suspicious", "block_autorun", "include_fixed"):
                if key in body:
                    usb_cfg[key] = body[key]
            ingest_cfg = ui.cfg.setdefault("ingest", {})
            for key in ("enabled", "url", "token_env", "device_name", "interval_seconds"):
                if key in body:
                    ingest_cfg[key] = body[key]
            # The settings page uses friendlier names than the config file.
            for page_key, section, key in (
                ("ingest_url", "ingest", "url"),
                ("ingest_device", "ingest", "device_name"),
                ("usb_enabled", "usb", "enabled"),
                ("usb_block", "usb", "block_malicious"),
                ("usb_block_suspicious", "usb", "block_suspicious"),
                ("scanner_defender", "scanner", "use_defender"),
                ("scanner_auto", "scanner", "auto_scan_new_files"),
                ("ransomware_enabled", "ransomware", "enabled"),
                ("ransomware_action", "ransomware", "action"),
                ("ransomware_kill_after_suspend", "ransomware", "kill_after_suspend"),
            ):
                if page_key in body:
                    ui.cfg.setdefault(section, {})[key] = body[page_key]
            # The key is write-only from the page: an empty value means "leave it".
            if str(body.get("ingest_token") or "").strip():
                ingest_cfg["token"] = str(body.get("ingest_token")).strip()
            # Turning the USB guard on at runtime starts it; turning it off stops
            # the scan loop but keeps the verdicts already recorded.
            if not (ui.cfg.get("usb") or {}).get("enabled", True):
                ui.agent.usb.stop()
            else:
                ui.agent.usb.start()
            if not (ui.cfg.get("ransomware") or {}).get("enabled", True):
                ui.agent.ransomware.stop()
            else:
                ui.agent.ransomware.start()
            if isinstance(agent_cfg.get("language"), str):
                ui.agent.notifier.lang = "ar" if agent_cfg["language"].startswith("ar") else "en"
            ui.reputation.enabled = bool(reputation_cfg.get("enabled"))
            ui.reputation.key_env = reputation_cfg.get("api_key_env") or ui.reputation.key_env
            config_mod.save(ui.cfg)

    return Handler


def serve(agent, store, quarantine, sync, reputation, cfg, session=None, port: int = 8787) -> UiServer:
    ui = UiServer(agent, store, quarantine, sync, reputation, cfg, session=session, port=port)
    ui.start()
    return ui
