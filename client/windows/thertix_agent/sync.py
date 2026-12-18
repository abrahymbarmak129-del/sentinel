"""Send events straight to Supabase PostgREST.

  POST {base}/rest/v1/security_events
  apikey: <publishable key>
  Authorization: Bearer <the signed in user's JWT>

No edge function, no service key. Row level security on the platform decides
what the signed in account may insert, which is the point: the agent holds
nothing that outlives that user's session.

The column set is discovered, not assumed: if PostgREST rejects a column the
table does not have, the agent drops that column, remembers the working set and
retries, so it fits the real security_events schema without a rebuild.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from . import __version__
from .auth import AuthError, Session
from .rules import RULES_BY_ID
from .store import Store

UNKNOWN_COLUMN_RE = re.compile(
    r"Could not find the '([A-Za-z0-9_]+)' column|column \"?([A-Za-z0-9_]+)\"? of relation", re.I
)


class SyncWorker:
    def __init__(self, cfg: Dict[str, Any], store: Store, session: Session):
        self.cfg = cfg
        self.store = store
        self.session = session
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.last_result: Dict[str, Any] = {"ok": None, "ts": None, "message": "not started"}
        self._backoff = 0.0

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            interval = int((self.cfg.get("platform") or {}).get("sync_interval_seconds") or 60)
            try:
                self.flush()
            except Exception as exc:  # never kill the worker
                self._record(False, "unexpected: %s" % type(exc).__name__)
            self._stop.wait(max(5, interval + self._backoff))

    # --------------------------------------------------------------- payload
    # The live security_events schema, and nothing outside it:
    #   id, source, severity, status, attack_category, source_ip, target_resource,
    #   description, raw_payload, detected_at, asset_id, created_at
    # id, asset_id, created_at and status are left to the platform defaults.
    # status is an enum (event_status: open, investigating, resolved,
    # false_positive) whose default is open, so the agent never sends it.
    # attack_category is an enum of network attack types (brute_force, ddos,
    # other, port_scanning, sql_injection, suspicious_login, unauthorized_access).
    # Endpoint findings are none of those, so it is always "other"; the internal
    # endpoint category travels inside raw_payload.endpoint_category.
    # severity is an enum of low, medium, high, critical, so "info" becomes "low".
    SEVERITY_VALUES = {
        "info": "low",
        "low": "low",
        "medium": "medium",
        "high": "high",
        "critical": "critical",
    }

    ENDPOINT_CATEGORY = {
        "proc_unusual_path": "process",
        "proc_masquerade": "process",
        "proc_encoded_powershell": "process",
        "proc_lolbin": "process",
        "proc_new_autorun": "persistence",
        "net_unusual_port": "network",
        "net_unusual_process": "network",
        "file_double_extension": "file",
        "file_executable_in_user_folder": "file",
        "file_browser_dropped_script": "file",
        "file_macro_document": "file",
        "hash_bad_reputation": "malware",
    }

    def severity_value(self, severity: str) -> str:
        return self.SEVERITY_VALUES.get(str(severity or "").lower(), "low")

    def endpoint_category(self, rule_id: str) -> str:
        """The agent's own category, kept in raw_payload only."""
        if rule_id in self.ENDPOINT_CATEGORY:
            return self.ENDPOINT_CATEGORY[rule_id]
        rule = RULES_BY_ID.get(rule_id) or {}
        return str(rule.get("category") or "unknown")

    def description(self, event: Dict[str, Any]) -> str:
        data = event.get("data") or {}
        title = data.get("title_en") or event.get("rule_id") or "detection"
        subject = (event.get("subject") or "").strip()
        detail = (event.get("detail") or "").strip()
        text = title
        if subject and subject not in title:
            text += ": " + subject
        if detail and detail not in (subject, title) and detail not in text:
            text += " - " + detail
        return _short(text, 500)

    def base_row(self, event: Dict[str, Any]) -> Dict[str, Any]:
        platform = self.cfg.get("platform") or {}
        data = dict(event.get("data") or {})
        file_path = event.get("file_path") or ""
        target = file_path or data.get("exe_path") or data.get("process_path") or event.get("subject") or ""
        source_ip = data.get("remote") or data.get("source_ip") or None
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(event["ts"]))
        raw = dict(data)
        raw.update({
            "agent": "thertix-endpoint-agent",
            "endpoint_category": self.endpoint_category(event["rule_id"]),
            "agent_severity": event["severity"],
            "agent_version": __version__,
            "rule_id": event["rule_id"],
            "title_en": data.get("title_en", ""),
            "title_ar": data.get("title_ar", ""),
            "subject": event.get("subject") or "",
            "detail": event.get("detail") or "",
            "file_path": file_path or None,
            "pid": event.get("pid"),
            "device_name": platform.get("device_name") or socket.gethostname(),
            "hostname": socket.gethostname(),
            "local_event_id": event.get("id"),
        })
        return {
            "source": "thertix-agent",
            "severity": self.severity_value(event["severity"]),
            "attack_category": "other",
            "source_ip": source_ip,
            "target_resource": target[:400] if target else None,
            "description": self.description(event),
            "raw_payload": raw,
            "detected_at": stamp,
        }

    def _columns(self) -> Optional[List[str]]:
        return self.store.kv_get("events_columns")

    def _set_columns(self, columns: List[str]) -> None:
        self.store.kv_set("events_columns", columns)

    def build_rows(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        columns = self._columns()
        rows = []
        for event in events:
            row = self.base_row(event)
            if columns:
                row = {k: v for k, v in row.items() if k in columns}
            rows.append(row)
        return rows

    # -------------------------------------------------------------- requests
    def _headers(self) -> Dict[str, str]:
        platform = self.cfg.get("platform") or {}
        key = str(platform.get("publishable_key") or "").strip()
        if not key:
            raise ValueError("publishable key is not configured")
        token = self.session.ensure_token()
        return {
            "apikey": key,
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Prefer": "return=minimal",
        }

    def _table_url(self) -> str:
        platform = self.cfg.get("platform") or {}
        base = str(platform.get("base_url") or "").rstrip("/")
        if not base:
            raise ValueError("platform url is not configured")
        table = platform.get("events_table") or "security_events"
        return "%s/rest/v1/%s" % (base, urllib.parse.quote(table))

    # ----------------------------------------------------------------- flush
    def flush(self) -> Dict[str, Any]:
        platform = self.cfg.get("platform") or {}
        batch = int(platform.get("batch_size") or 50)
        pending = self.store.pending_events(batch)
        if not pending:
            self._record(True, "nothing to sync")
            return self.last_result
        if not self.session.status()["signed_in"]:
            self._record(False, "%d event(s) queued, sign in to send them" % len(pending))
            return self.last_result
        try:
            url = self._table_url()
            rows = self.build_rows(pending)
            ids = [e["id"] for e in pending]
            attempt = 0
            while True:
                attempt += 1
                headers = self._headers()
                body = json.dumps(rows).encode("utf-8")
                req = urllib.request.Request(url, data=body, headers=headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=25) as resp:
                        resp.read()
                    self.store.mark_synced(ids)
                    self._backoff = 0.0
                    table = platform.get("events_table") or "security_events"
                    self._record(True, "sent %d event(s) to %s" % (len(ids), table))
                    return self.last_result
                except urllib.error.HTTPError as exc:
                    detail = ""
                    try:
                        detail = exc.read().decode("utf-8", "replace")
                    except Exception:
                        detail = ""
                    if exc.code in (400, 404) and attempt <= 8:
                        missing = self._unknown_column(detail, rows)
                        if missing:
                            kept = [c for c in (self._columns() or list(rows[0].keys())) if c != missing]
                            self._set_columns(kept)
                            rows = [{k: v for k, v in row.items() if k != missing} for row in rows]
                            continue
                    if exc.code == 401:
                        self.store.mark_sync_error(ids, "HTTP 401")
                        self._record(False, "the platform rejected the session, sign in again")
                        self.session.clear()
                        self._backoff = 30
                        return self.last_result
                    if exc.code in (403, 42501):
                        self.store.mark_sync_error(ids, "HTTP 403")
                        self._record(False, "row level security blocked the insert: %s" % _short(detail))
                        self._backoff = 120
                        return self.last_result
                    self.store.mark_sync_error(ids, "http %s %s" % (exc.code, _short(detail)))
                    self._record(False, "platform returned HTTP %s %s" % (exc.code, _short(detail)))
                    self._backoff = min(600.0, max(30.0, self._backoff * 2 or 30.0))
                    return self.last_result
                except (urllib.error.URLError, ssl.SSLError, OSError) as exc:
                    message = str(getattr(exc, "reason", exc))
                    self.store.mark_sync_error(ids, message)
                    self._backoff = min(600.0, max(30.0, self._backoff * 2 or 30.0))
                    self._record(False, "cannot reach the platform: %s" % message)
                    return self.last_result
        except AuthError as exc:
            self._record(False, "%s, %d event(s) queued" % (exc, len(pending)))
            return self.last_result
        except ValueError as exc:
            self._record(False, str(exc))
            return self.last_result

    @staticmethod
    def _unknown_column(detail: str, rows: List[Dict[str, Any]]) -> Optional[str]:
        match = UNKNOWN_COLUMN_RE.search(detail or "")
        if not match:
            return None
        name = match.group(1) or match.group(2)
        if name and rows and name in rows[0]:
            return name
        return None

    # ------------------------------------------------------------ diagnostics
    def test_connection(self) -> Dict[str, Any]:
        try:
            url = self._table_url()
            headers = self._headers()
        except AuthError as exc:
            return {"ok": False, "message": "sign in first: %s" % exc}
        except ValueError as exc:
            return {"ok": False, "message": str(exc)}
        probe = url + "?select=*&limit=1"
        req = urllib.request.Request(probe, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8", "replace")
            columns = []
            try:
                payload = json.loads(raw)
                if isinstance(payload, list) and payload and isinstance(payload[0], dict):
                    columns = list(payload[0].keys())
            except ValueError:
                pass
            return {"ok": True, "message": "signed in and the table answered (HTTP 200)",
                    "status": 200, "columns": columns}
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = _short(exc.read().decode("utf-8", "replace"))
            except Exception:
                pass
            if exc.code == 401:
                self.session.clear()
                return {"ok": False, "message": "session rejected, sign in again", "status": 401}
            return {"ok": False, "message": "HTTP %s %s" % (exc.code, detail), "status": exc.code}
        except (urllib.error.URLError, OSError) as exc:
            return {"ok": False, "message": "cannot reach the platform: %s" % getattr(exc, "reason", exc)}

    def _record(self, ok: bool, message: str) -> None:
        self.last_result = {"ok": ok, "ts": time.time(), "message": message}


def _short(text: str, limit: int = 220) -> str:
    return " ".join((text or "").split())[:limit]
