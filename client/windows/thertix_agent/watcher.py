"""The agent engine: collectors -> detectors -> store -> warning -> quarantine.

Each loop runs in its own daemon thread and records its own health, so the
Overview tab can show whether the agent is actually watching.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import config as config_mod
from . import platform_win
from . import scanner
from .detectors import (
    BROWSER_NAMES,
    apply_policy,
    check_autoruns,
    check_connection,
    check_file,
    check_process,
    detection_to_event,
    should_quarantine,
)
from .models import Detection, FileInfo, ProcessInfo
from .notify import Notifier
from .quarantine import Quarantine, sha256_of
from .ransomware import RansomwareGuard
from .reputation import Reputation
from .rules import severity_rank
from .store import Store
from .sync import SyncWorker
from .usb import UsbGuard

DEDUPE_TTL = 600.0


class Agent:
    def __init__(self, cfg: Dict[str, Any], store: Store, quarantine: Quarantine,
                 notifier: Notifier, reputation: Reputation, sync: SyncWorker,
                 reporter=None):
        self.cfg = cfg
        self.store = store
        self.quarantine = quarantine
        self.notifier = notifier
        self.reputation = reputation
        self.sync = sync
        self.reporter = reporter
        self._report_lock = threading.Lock()
        self.usb = UsbGuard(cfg, store, quarantine, on_findings=self._on_usb_findings,
                            notifier=notifier, reporter=reporter)
        self.ransomware = RansomwareGuard(
            cfg, store, quarantine.directory,
            on_detection=self._on_ransomware,
            notifier=notifier,
            data_dir=config_mod.app_data_dir(),
        )
        self.started_at = time.time()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._seen_pids: Set[int] = set()
        self._seen_files: Dict[str, Tuple[float, int]] = {}
        self._recent: Dict[str, float] = {}
        self._lock = threading.RLock()
        self.browser_running = False
        self.health: Dict[str, Any] = {
            "process_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "file_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "network_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "autorun_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "content_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "usb_scan": {"ok": None, "ts": None, "count": 0, "message": ""},
            "ransomware": {"ok": None, "ts": None, "count": 0, "message": ""},
        }

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self.notifier.start()
        # The ingest reporter is the supported path to the dashboard; the old
        # PostgREST sync is only started when no ingest route is configured.
        if self.reporter is not None and self.reporter.enabled:
            self.reporter.start()
        else:
            self.sync.start()
        self.usb.start()
        self.ransomware.start()
        for name, target in (
            ("process-monitor", self._process_loop),
            ("file-monitor", self._file_loop),
            ("autorun-monitor", self._autorun_loop),
        ):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        self.notifier.stop()
        self.usb.stop()
        self.ransomware.stop()
        self.sync.stop()
        if self.reporter is not None:
            self.reporter.stop()

    # ------------------------------------------------------------------ emitting
    def _dedupe(self, key: str) -> bool:
        """True if this key was already reported inside the TTL window."""
        now = time.time()
        with self._lock:
            for old in [k for k, ts in self._recent.items() if now - ts > DEDUPE_TTL]:
                self._recent.pop(old, None)
            if key in self._recent:
                return True
            self._recent[key] = now
            return False

    def handle_detections(self, detections: Iterable[Detection], quarantine_files: bool = True) -> List[Dict[str, Any]]:
        """Persist detections, warn, optionally quarantine. Returns stored events."""
        detections = apply_policy(list(detections), self.cfg)
        if not detections:
            return []
        lang = (self.cfg.get("agent") or {}).get("language") or "en"
        stored: List[Dict[str, Any]] = []
        for det in detections:
            key = "%s|%s|%s" % (det.rule_id, det.subject, det.detail)
            if self._dedupe(key):
                continue
            event = detection_to_event(det, lang)
            event_id = self.store.add_event(event)
            event["id"] = event_id

            action = str((det.data or {}).get("action") or "monitored")
            if quarantine_files and should_quarantine(det, self.cfg):
                try:
                    record = self.quarantine.quarantine_file(
                        det.file_path, rule_id=det.rule_id, event_id=event_id, reason=det.detail
                    )
                    event["quarantined"] = {"id": record["id"], "path": record["quarantine_path"]}
                    action = "blocked"
                except OSError as exc:
                    event["quarantine_error"] = str(exc)
                    action = "monitored"
            # The dashboard row says what actually happened, not what we meant to do.
            event.setdefault("data", {})
            event["data"]["action"] = action
            if event.get("quarantined"):
                event["data"]["quarantine_id"] = event["quarantined"]["id"]
            self.store.set_event_data(event_id, event["data"])

            notify_min = str((self.cfg.get("agent") or {}).get("notify_min_severity") or "medium")
            if severity_rank(det.severity) >= severity_rank(notify_min):
                self.notifier.warn(event)
            stored.append(event)
        if stored:
            self._kick_report()
        return stored

    # -------------------------------------------------------------- process loop
    def _process_loop(self) -> None:
        while not self._stop.is_set():
            interval = int((self.cfg.get("agent") or {}).get("scan_interval_seconds") or 20)
            try:
                self.scan_processes()
                self.scan_network()
            except Exception as exc:  # keep the loop alive
                self._mark("process_scan", False, 0, "%s: %s" % (type(exc).__name__, exc))
            self._stop.wait(max(5, interval))

    def scan_processes(self) -> List[Dict[str, Any]]:
        procs = platform_win.list_processes()
        self.browser_running = any(
            (p.name or "").lower() in BROWSER_NAMES for p in procs.values()
        )
        new_pids = [pid for pid in procs if pid not in self._seen_pids]
        if new_pids:
            cmds = platform_win.command_lines(new_pids)
            for pid in new_pids:
                if pid in procs:
                    procs[pid].cmdline = cmds.get(pid, "")
        detections: List[Detection] = []
        for pid in new_pids:
            proc = procs.get(pid)
            if not proc:
                continue
            detections.extend(check_process(proc, self.cfg))
        with self._lock:
            self._seen_pids = set(procs.keys())
        self._mark("process_scan", True, len(procs), "watching %d processes" % len(procs))
        return self.handle_detections(detections, quarantine_files=False)

    def scan_network(self) -> List[Dict[str, Any]]:
        procs = platform_win.list_processes()
        connections = platform_win.list_connections(procs)
        detections: List[Detection] = []
        for conn in connections:
            if conn.remote_port == 0:
                continue
            if not conn.remote_host or conn.remote_host in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                continue
            if conn.state.upper() == "LISTEN":
                continue
            detections.extend(check_connection(conn, procs.get(conn.pid), self.cfg))
        self._mark("network_scan", True, len(connections), "saw %d connections" % len(connections))
        return self.handle_detections(detections, quarantine_files=False)

    # ----------------------------------------------------------------- file loop
    def _file_loop(self) -> None:
        # Prime the baseline so files that already existed are not reported.
        self._prime_files()
        while not self._stop.is_set():
            interval = int((self.cfg.get("agent") or {}).get("file_scan_interval_seconds") or 30)
            try:
                self.scan_files()
            except Exception as exc:
                self._mark("file_scan", False, 0, "%s: %s" % (type(exc).__name__, exc))
            self._stop.wait(max(5, interval))

    def watch_dirs(self) -> List[str]:
        home = os.path.expanduser("~")
        agent_cfg = self.cfg.get("agent") or {}
        mapping = {
            "Downloads": os.path.join(home, "Downloads"),
            "Desktop": os.path.join(home, "Desktop"),
            "Documents": os.path.join(home, "Documents"),
            "Temp": os.environ.get("TEMP") or os.environ.get("TMPDIR") or "/tmp",
            "AppDataTemp": os.path.join(os.environ.get("LOCALAPPDATA", os.path.join(home, ".cache")), "Temp"),
            "Public": os.path.join(os.environ.get("PUBLIC", "/tmp"), ""),
        }
        dirs: List[str] = []
        for name in agent_cfg.get("watch_folders") or []:
            path = mapping.get(name, name)
            if path and os.path.isdir(path) and path not in dirs:
                dirs.append(path)
        for extra in agent_cfg.get("extra_folders") or []:
            path = os.path.expanduser(str(extra))
            if os.path.isdir(path) and path not in dirs:
                dirs.append(path)
        return dirs

    def _iter_files(self, root: str, max_depth: int = 2) -> Iterable[str]:
        root = os.path.abspath(root)
        base_depth = root.rstrip(os.sep).count(os.sep)
        try:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                depth = dirpath.count(os.sep) - base_depth
                if depth >= max_depth:
                    dirnames[:] = []
                for name in filenames:
                    yield os.path.join(dirpath, name)
        except OSError:
            return

    def _prime_files(self) -> None:
        for root in self.watch_dirs():
            for path in self._iter_files(root):
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                self._seen_files[path] = (stat.st_mtime, stat.st_size)
        self._mark("file_scan", True, len(self._seen_files), "baseline %d files" % len(self._seen_files))

    def scan_files(self) -> List[Dict[str, Any]]:
        detections: List[Detection] = []
        seen = 0
        max_bytes = int((self.cfg.get("detection") or {}).get("max_file_bytes") or 0)
        for root in self.watch_dirs():
            for path in self._iter_files(root):
                seen += 1
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                signature = (stat.st_mtime, stat.st_size)
                if self._seen_files.get(path) == signature:
                    continue
                self._seen_files[path] = signature
                if stat.st_size == 0:
                    continue
                if max_bytes and stat.st_size > max_bytes:
                    continue
                name = os.path.basename(path)
                info = FileInfo(
                    path=path,
                    name=name,
                    ext=os.path.splitext(name)[1].lower(),
                    size=stat.st_size,
                    created_at=stat.st_ctime,
                    modified_at=stat.st_mtime,
                    origin="browser" if self.browser_running else "unknown",
                )
                found = check_file(info, self.cfg, browser_running=self.browser_running)
                # Content scan: what the file is, not what it is called. Defender
                # is left out here (one process per file would cost a second each);
                # the manual and USB scans do run it.
                if self.scanner_enabled and self.scanner_auto:
                    try:
                        result = scanner.scan_file(path, self.cfg, use_defender=False)
                    except OSError:
                        result = None
                    if result:
                        self._mark_content_scan(result)
                        det = self._detection_from_scan(result)
                        if det:
                            found = list(found or []) + [det]
                if found and self.reputation.available:
                    try:
                        info.sha256 = sha256_of(path)
                    except OSError:
                        info.sha256 = ""
                    result = self.reputation.lookup(info.sha256) if info.sha256 else None
                    if result and int(result.get("malicious") or 0) > 0:
                        found.append(Detection(
                            rule_id="hash_bad_reputation",
                            severity="critical",
                            subject=name,
                            detail="%d engines flagged this file (%s)" % (
                                int(result.get("malicious") or 0), self.reputation.provider),
                            file_path=path,
                            data={"sha256": info.sha256, "result": result},
                        ))
                detections.extend(found)
        self._mark("file_scan", True, seen, "checked %d files" % seen)
        return self.handle_detections(detections, quarantine_files=True)

    # ------------------------------------------------------------ content scan
    @property
    def scanner_enabled(self) -> bool:
        return bool((self.cfg.get("scanner") or {}).get("enabled", True))

    @property
    def scanner_auto(self) -> bool:
        return bool((self.cfg.get("scanner") or {}).get("auto_scan_new_files", True))

    def _mark_content_scan(self, result: Dict[str, Any]) -> None:
        self._mark("content_scan", True, 1, "%s: %s (%s)" % (
            result.get("name") or "file", result.get("verdict"), ", ".join(result.get("layers") or []) or "no layers"))

    @staticmethod
    def brief_scan(result: Dict[str, Any]) -> Dict[str, Any]:
        """The part of a scan result worth storing and sending on."""
        return {
            "path": result.get("path"),
            "name": result.get("name"),
            "size": result.get("size"),
            "sha256": result.get("sha256"),
            "verdict": result.get("verdict"),
            "score": result.get("score"),
            "layers": result.get("layers") or [],
            "notes": (result.get("notes") or [])[:5],
            "findings": [
                {
                    "id": f.get("id"),
                    "title_en": f.get("title_en"),
                    "title_ar": f.get("title_ar"),
                    "severity": f.get("severity"),
                    "layer": f.get("layer"),
                    "evidence": f.get("evidence"),
                }
                for f in (result.get("findings") or [])
            ],
        }

    def _detection_from_scan(self, result: Dict[str, Any], device: str = "") -> Optional[Detection]:
        verdict = str(result.get("verdict") or "")
        if verdict not in ("malicious", "suspicious"):
            return None
        findings = result.get("findings") or []
        ids = ", ".join(sorted({str(f.get("id")) for f in findings if f.get("id")})) or "no rule id"
        return Detection(
            rule_id="client_file_threat" if verdict == "malicious" else "client_file_suspicious",
            severity=scanner.severity_for_verdict(result) if verdict == "malicious" else "medium",
            subject=str(result.get("name") or ""),
            detail=("%s: %s" % (result.get("path") or "", ids))[:400],
            file_path=result.get("path"),
            data={
                "scan": self.brief_scan(result),
                "device": device,
                "verdict": verdict,
                "score": result.get("score"),
                "sha256": result.get("sha256"),
                "action": "blocked" if verdict == "malicious" else "monitored",
            },
        )

    def scan_path_now(self, path: str, use_defender: Optional[bool] = None,
                      block: bool = False) -> Dict[str, Any]:
        """Scan a file or a folder on demand (the local UI and the CLI use this).

        A single file you point at is blocked when it is malicious - that is the
        whole point of scanning it. A folder scan only blocks when `block` is
        asked for, so inspecting a folder never eats files nobody asked to
        touch.
        """
        if not self.scanner_enabled:
            return {"ok": False, "error": "content scanning is switched off in the config"}
        target = os.path.abspath(os.path.expandvars(os.path.expanduser(path or "")))
        if os.path.isdir(target):
            summary = scanner.scan_tree(target, self.cfg, use_defender=use_defender)
            detections = [d for d in (
                [self._detection_from_scan(item, target) for item in summary["malicious"] + summary["suspicious"]]
            ) if d]
            events = self.handle_detections(detections, quarantine_files=bool(block))
            self._mark("content_scan", True, summary["files_scanned"],
                       "folder %s: %d malicious, %d suspicious of %d files" % (
                           target, len(summary["malicious"]), len(summary["suspicious"]), summary["files_scanned"]))
            return {"ok": True, "kind": "folder", "summary": summary, "events": len(events)}
        if not os.path.isfile(target):
            return {"ok": False, "error": "no such file or folder: %s" % target}
        result = scanner.scan_file(target, self.cfg, use_defender=use_defender)
        det = self._detection_from_scan(result)
        events = self.handle_detections([det], quarantine_files=True) if det else []
        self._mark_content_scan(result)
        return {"ok": True, "kind": "file", "result": result, "events": len(events)}

    # ------------------------------------------------------------------ usb
    def _on_usb_findings(self, detections: Iterable[Detection]) -> List[Dict[str, Any]]:
        """The USB guard blocked the files; here they become events."""
        return self.handle_detections(detections, quarantine_files=False)

    def scan_usb_now(self, root: str) -> Dict[str, Any]:
        record = self.usb.scan_drive(root, reason="manual")
        self._mark("usb_scan", True, len(record.get("blocked") or []),
                   "drive %s: %s" % (root, record.get("verdict")))
        return record

    # ------------------------------------------------------------ ransomware
    def _on_ransomware(self, detections: Iterable[Detection]) -> List[Dict[str, Any]]:
        """The guard already froze the writer and saved the files; this records it."""
        stored = self.handle_detections(detections, quarantine_files=False)
        guard = self.ransomware.status()
        self._mark("ransomware", True, guard.get("files_tracked") or 0,
                   "guarding %d file(s), %d pre-change copies" % (
                       guard.get("files_tracked") or 0, guard.get("shadow_copies") or 0))
        return stored

    def restore_recovery(self, ids: Optional[Iterable[int]] = None) -> Dict[str, Any]:
        """Put saved copies back. With no ids, every file still pending."""
        if ids is None:
            ids = [item["id"] for item in self.store.recovery_list(2000) if not item.get("restored_at")]
        return self.ransomware.restore(list(ids))

    # --------------------------------------------------------------- autoruns
    def _autorun_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_autoruns()
            except Exception as exc:
                self._mark("autorun_scan", False, 0, "%s: %s" % (type(exc).__name__, exc))
            self._stop.wait(300)

    def scan_autoruns(self) -> List[Dict[str, Any]]:
        current = platform_win.list_autoruns()
        baseline = self.store.kv_get("autorun_baseline")
        if baseline is None:
            self.store.kv_set("autorun_baseline", current)
            self._mark("autorun_scan", True, len(current), "baseline %d startup entries" % len(current))
            return []
        detections = check_autoruns(current, baseline)
        self._mark("autorun_scan", True, len(current), "watching %d startup entries" % len(current))
        stored = self.handle_detections(detections, quarantine_files=False)
        if current != baseline:
            self.store.kv_set("autorun_baseline", current)
        return stored

    # --------------------------------------------------------------- reporting
    def _kick_report(self) -> None:
        """Send queued events now instead of waiting for the next interval."""
        reporter = self.reporter
        if reporter is None or not reporter.enabled:
            return
        if not self._report_lock.acquire(False):
            return

        def run() -> None:
            try:
                reporter.flush()
            except Exception:
                pass
            finally:
                self._report_lock.release()

        threading.Thread(target=run, name="report-kick", daemon=True).start()

    # -------------------------------------------------------------------- misc
    def _mark(self, key: str, ok: bool, count: int, message: str) -> None:
        self.health[key] = {"ok": ok, "ts": time.time(), "count": count, "message": message}

    def status(self) -> Dict[str, Any]:
        return {
            "running": any(t.is_alive() for t in self._threads),
            "started_at": self.started_at,
            "uptime_seconds": int(time.time() - self.started_at),
            "watch_dirs": self.watch_dirs(),
            "health": self.health,
            "browser_running": self.browser_running,
            "reputation": self.reputation.status(),
            "sync": self.sync.last_result,
            "report": self.reporter.status() if self.reporter is not None else {"enabled": False},
            "usb": self.usb.status(),
            "ransomware": self.ransomware.status(),
            "scanner": {
                "enabled": self.scanner_enabled,
                "use_defender": bool((self.cfg.get("scanner") or {}).get("use_defender", True)),
                "defender_available": bool(scanner.defender_path()),
                "rules": len(scanner.rules_for(self.cfg)),
                "signatures": len(scanner.load_signatures(self.cfg)["hashes"]),
            },
            "is_admin": platform_win.is_admin(),
        }
