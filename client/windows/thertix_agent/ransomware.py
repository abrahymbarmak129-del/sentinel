"""Ransomware behaviour guard: notice encryption while it is happening.

What this does, in the order it happens:

  1. it keeps a snapshot of the watched folders (default: Documents, Desktop,
     Downloads) and re-reads them every couple of seconds;
  2. from the difference it counts what changed: files modified, files renamed,
     extensions changed, files deleted;
  3. it also samples how many bytes each running process has written
     (`GetProcessIoCounters` on Windows, `/proc/<pid>/io` elsewhere), which is
     what makes "attributed to one process" mean something rather than a guess;
  4. when a burst crosses the threshold it picks the writer with the biggest
     write delta, and - if that process is not on the protected list - suspends
     it (reversible) or kills it, depending on the config;
  5. it keeps a copy of every file in the watched folders *as it was before the
     change*, so the files the burst touched can be put back. Those copies are
     moved into a recovery set for that burst, and the event says how many;
  6. it raises one high severity event, which reaches the dashboard as
     CLIENT/RANSOMWARE-BEHAVIOUR, and lists the recovery set in the local UI.

What this is not: a file system filter driver. A fast encryptor can still touch
files inside one poll interval plus the threshold before the guard fires. The
protection is behaviour detection plus a copy of the files, not prevention at
the file system level. Say that plainly in the demo.

The detection, the policy and the store are pure functions of paths and
records, so the whole thing is tested on any OS, including a live run against a
real encrypting process (tests/test_ransomware.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

IS_WINDOWS = sys.platform.startswith("win")

SHADOW_DIR_NAME = "shadow"
RECOVERY_DIR_NAME = "recovery"

# Never suspend these, whatever they are writing: the shell, editors, office,
# backup and sync tools legitimately touch hundreds of files.
DEFAULT_PROTECTED = [
    "explorer.exe", "dwm.exe", "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "services.exe", "smss.exe", "wininit.exe", "taskhostw.exe", "searchindexer.exe",
    "msmpeng.exe", "securityhealthservice.exe", "code.exe", "devenv.exe", "pycharm64.exe",
    "sublime_text.exe", "notepad++.exe", "notepad.exe", "winword.exe", "excel.exe",
    "powerpnt.exe", "outlook.exe", "onedrive.exe", "dropbox.exe", "googledrivesync.exe",
    "backup.exe", "robocopy.exe", "7zfm.exe", "winrar.exe", "git.exe", "git-remote-https",
    "systemd", "init", "bash", "zsh", "sh", "tmux", "sshd", "systemd-journald",
]


# --------------------------------------------------------------------- records

@dataclass
class FileState:
    mtime: float
    size: int
    ino: int = 0


@dataclass
class Change:
    kind: str            # modified | renamed | deleted | created
    path: str            # the path that changed (the old one for a rename)
    new_path: str = ""
    ext_changed: bool = False
    size: int = 0


@dataclass
class Burst:
    started_at: float
    fired_at: float
    modified: int = 0
    renamed: int = 0
    deleted: int = 0
    ext_changed: int = 0
    created: int = 0
    paths: List[str] = field(default_factory=list)
    trigger: str = ""


# ------------------------------------------------------------------- snapshot

def snapshot_tree(roots: Sequence[str], exclude: Sequence[str] = (),
                  max_files: int = 50000, max_depth: int = 6) -> Dict[str, FileState]:
    """path -> state, for every file under the roots. Cheap enough at 2s."""
    out: Dict[str, FileState] = {}
    excluded = [os.path.abspath(p).lower() for p in exclude if p]
    for root in roots:
        root = os.path.abspath(root)
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if dirpath.count(os.sep) - base_depth >= max_depth:
                dirnames[:] = []
            low = dirpath.lower()
            if any(low.startswith(bad) for bad in excluded):
                dirnames[:] = []
                continue
            for name in filenames:
                if len(out) >= max_files:
                    return out
                path = os.path.join(dirpath, name)
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                out[path] = FileState(stat.st_mtime, stat.st_size, int(getattr(stat, "st_ino", 0) or 0))
    return out


def diff_snapshots(previous: Dict[str, FileState],
                   current: Dict[str, FileState]) -> List[Change]:
    """What changed between two snapshots, with renames matched by inode+size."""
    changes: List[Change] = []
    for path, state in current.items():
        old = previous.get(path)
        if old is None:
            continue
        if old.mtime != state.mtime or old.size != state.size:
            changes.append(Change("modified", path, size=state.size))

    vanished = [p for p in previous if p not in current]
    appeared = [p for p in current if p not in previous]
    # A rename shows up as one path gone and another arrived with the same
    # inode and size. Without an inode (0 on some file systems) fall back to
    # size plus the same folder.
    used: Set[str] = set()
    for old_path in vanished:
        old = previous[old_path]
        match = None
        for new_path in appeared:
            if new_path in used:
                continue
            new = current[new_path]
            same_ino = old.ino and new.ino and old.ino == new.ino
            same_size = old.size == new.size
            if same_ino or (not old.ino and same_size
                            and os.path.dirname(old_path) == os.path.dirname(new_path)):
                match = new_path
                break
        if match:
            used.add(match)
            ext_changed = os.path.splitext(old_path)[1].lower() != os.path.splitext(match)[1].lower()
            changes.append(Change("renamed", old_path, new_path=match,
                                  ext_changed=ext_changed, size=old.size))
        else:
            changes.append(Change("deleted", old_path, size=old.size))

    for path in appeared:
        if path not in used:
            changes.append(Change("created", path, size=current[path].size))
    return changes


# -------------------------------------------------------------------- detector

class BurstDetector:
    """Counts changes in a sliding window and decides when a burst is ransomware.

    Tier A fires on renames or extension changes: encryption renames files, so
    this is the signal that is hard to produce by accident.
    Tier B fires on plain modification volume, but only with a writer that has
    pushed a lot of bytes, so unzipping an archive does not suspend a process.
    """

    def __init__(self, cfg: Optional[Dict[str, Any]] = None):
        conf = (cfg or {}).get("ransomware") or {}
        self.window = float(conf.get("window_seconds", 10))
        self.rename_threshold = int(conf.get("rename_threshold", 10))
        self.modify_threshold = int(conf.get("modify_threshold", 30))
        self.write_bytes_threshold = int(conf.get("write_bytes_threshold", 4 * 1024 * 1024))
        self.cooldown = float(conf.get("cooldown_seconds", 120))
        self._events: List[Tuple[float, Change]] = []
        self._last_fired = 0.0

    def add(self, changes: Iterable[Change], now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        for change in changes:
            self._events.append((now, change))
        self._prune(now)

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        self._events = [(ts, ch) for ts, ch in self._events if ts >= cutoff]

    def counts(self, now: Optional[float] = None) -> Dict[str, int]:
        now = time.time() if now is None else now
        self._prune(now)
        out = {"modified": 0, "renamed": 0, "deleted": 0, "created": 0, "ext_changed": 0}
        for _, change in self._events:
            if change.kind in out:
                out[change.kind] += 1
            if change.ext_changed:
                out["ext_changed"] += 1
        out["total"] = out["modified"] + out["renamed"] + out["deleted"]
        return out

    def evaluate(self, write_bytes: int, now: Optional[float] = None) -> Optional[Burst]:
        """Return a Burst when the window crossed a threshold, else None."""
        now = time.time() if now is None else now
        counts = self.counts(now)
        if now - self._last_fired < self.cooldown:
            return None
        # A rename that changes the extension shows up in both counters; it is
        # still one rename, so take the larger of the two rather than the sum.
        rename_signal = max(counts["renamed"], counts["ext_changed"])
        trigger = ""
        if rename_signal >= self.rename_threshold:
            trigger = "%d renames / extension changes in %.0fs" % (rename_signal, self.window)
        elif counts["total"] >= self.modify_threshold and write_bytes >= self.write_bytes_threshold:
            trigger = "%d files changed in %.0fs with %s written" % (
                counts["total"], self.window, human_bytes(write_bytes))
        if not trigger:
            return None
        self._last_fired = now
        paths: List[str] = []
        for _, change in self._events:
            # Only the path that existed before the change can be recovered. The
            # new name holds the encrypted bytes, so putting it in the recovery
            # set would offer to "restore" a file that was never saved.
            if change.path not in paths:
                paths.append(change.path)
        burst = Burst(started_at=self._events[0][0] if self._events else now, fired_at=now,
                      modified=counts["modified"], renamed=counts["renamed"],
                      deleted=counts["deleted"], ext_changed=counts["ext_changed"],
                      created=counts["created"], paths=paths, trigger=trigger)
        self._events = []
        return burst


def human_bytes(value: int) -> str:
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return "%.1f %s" % (value, unit) if unit != "B" else "%d B" % value
        value /= 1024
    return "%d B" % value


# ---------------------------------------------------------------- process IO

def process_write_bytes(pid: int) -> Optional[int]:
    """Bytes this process has written so far, or None when it cannot be read."""
    if IS_WINDOWS:  # pragma: no cover - Windows only
        return _windows_write_bytes(pid)
    try:
        with open("/proc/%d/io" % pid, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                # wchar counts bytes the process wrote, cache included. write_bytes
                # only counts what reached storage, which lags behind badly for a
                # process writing thousands of small files.
                if line.startswith("wchar:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _windows_write_bytes(pid: int) -> Optional[int]:  # pragma: no cover - Windows only
    try:
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            counters = IO_COUNTERS()
            if kernel32.GetProcessIoCounters(handle, ctypes.byref(counters)):
                return int(counters.WriteTransferCount)
            return None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def sample_write_bytes(pids: Iterable[int]) -> Dict[int, int]:
    out: Dict[int, int] = {}
    for pid in pids:
        value = process_write_bytes(pid)
        if value is not None:
            out[int(pid)] = value
    return out


# ------------------------------------------------------------ process control

def suspend_process(pid: int) -> Tuple[bool, str]:
    if IS_WINDOWS:  # pragma: no cover - Windows only
        return _windows_process_call(pid, "suspend")
    try:
        os.kill(int(pid), signal.SIGSTOP)
        return True, "SIGSTOP"
    except OSError as exc:
        return False, str(exc)


def resume_process(pid: int) -> Tuple[bool, str]:
    if IS_WINDOWS:  # pragma: no cover - Windows only
        return _windows_process_call(pid, "resume")
    try:
        os.kill(int(pid), signal.SIGCONT)
        return True, "SIGCONT"
    except OSError as exc:
        return False, str(exc)


def kill_process(pid: int) -> Tuple[bool, str]:
    if IS_WINDOWS:  # pragma: no cover - Windows only
        return _windows_process_call(pid, "kill")
    try:
        os.kill(int(pid), signal.SIGKILL)
        return True, "SIGKILL"
    except OSError as exc:
        return False, str(exc)


def _windows_process_call(pid: int, action: str) -> Tuple[bool, str]:  # pragma: no cover
    try:
        import ctypes

        PROCESS_SUSPEND_RESUME = 0x0800
        PROCESS_TERMINATE = 0x0001
        kernel32 = ctypes.windll.kernel32
        if action == "kill":
            handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
            if not handle:
                return False, "OpenProcess failed"
            try:
                ok = bool(kernel32.TerminateProcess(handle, 1))
                return ok, "TerminateProcess" if ok else "TerminateProcess failed"
            finally:
                kernel32.CloseHandle(handle)
        handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
        if not handle:
            return False, "OpenProcess failed"
        try:
            ntdll = ctypes.windll.ntdll
            if action == "suspend":
                status = ntdll.NtSuspendProcess(handle)
            else:
                status = ntdll.NtResumeProcess(handle)
            return (status == 0), ("NtSuspendProcess" if action == "suspend" else "NtResumeProcess")
        finally:
            kernel32.CloseHandle(handle)
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)


# ------------------------------------------------------------------- suspect

def pick_suspect(previous: Dict[int, int], current: Dict[int, int],
                 processes: Dict[int, Any], own_pids: Sequence[int] = (),
                 protected: Sequence[str] = (),
                 min_writer_bytes: int = 16384) -> Dict[str, Any]:
    """The process that wrote the most between the two samples.

    The agent's own process is never a candidate: it writes the shadow copies of
    everything it sees, so on raw bytes it would always win and the real writer
    would never be looked at. A process on the protected list can still be the
    biggest writer, but it is only reported, never acted on; the returned
    suspect is then the largest writer that may be acted on.
    """
    protected_low = {str(p).lower() for p in protected}
    own = set(int(p) for p in own_pids)
    self_min_writer = int(min_writer_bytes)
    measured: List[Dict[str, Any]] = []
    started: List[Dict[str, Any]] = []
    for pid, now_value in current.items():
        if pid in own:
            continue
        proc = processes.get(pid)
        name = (getattr(proc, "name", "") or "")
        entry = {
            "pid": pid,
            "name": name,
            "exe_path": getattr(proc, "exe_path", "") or "",
            "protected": name.lower() in protected_low,
        }
        before = previous.get(pid)
        if before is None:
            # It appeared between two samples, which is exactly what an
            # encryptor dropped on the machine does. Its whole write count
            # happened after it started.
            total = int(now_value)
            if total >= self_min_writer:
                started.append(dict(entry, written_bytes=total,
                                    reason="written since it started"))
            continue
        delta = max(0, int(now_value) - int(before))
        if delta <= 0:
            continue
        measured.append(dict(entry, written_bytes=delta, reason="largest writer"))
    # A process with a measured delta is better evidence than one we only saw
    # appear, so only fall back to the second group when the first is empty.
    candidates = measured or started
    if not candidates:
        return {}
    candidates.sort(key=lambda c: c["written_bytes"], reverse=True)
    top_protected = candidates[0] if candidates[0]["protected"] else None
    for candidate in candidates:
        if not candidate["protected"]:
            chosen = dict(candidate)
            if top_protected:
                chosen["protected_writer"] = top_protected
                chosen["reason"] = "largest writer that may be acted on"
            return chosen
    chosen = dict(candidates[0])
    chosen["reason"] = "largest writer, on the protected list"
    return chosen


# --------------------------------------------------------------- shadow store

class ShadowStore:
    """A copy of every watched file as it was before it changed.

    Files are copied the first time the guard sees them, and re-copied only
    after a change has been recorded (so the copy always predates the change
    that is being recovered). Bounded by count and bytes.
    """

    def __init__(self, directory: str, store, cfg: Optional[Dict[str, Any]] = None):
        conf = (cfg or {}).get("ransomware") or {}
        self.directory = os.path.abspath(directory)
        self.store = store
        self.max_files = int(conf.get("shadow_max_files", 20000))
        self.max_bytes = int(conf.get("shadow_max_bytes", 2 * 1024 * 1024 * 1024))
        self.max_file_bytes = int(conf.get("shadow_max_file_bytes", 20 * 1024 * 1024))
        os.makedirs(self.directory, exist_ok=True)

    def _target(self, path: str) -> str:
        digest = hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:32]
        return os.path.join(self.directory, digest + ".copy")

    def has(self, path: str) -> bool:
        return self.store.shadow_get(path) is not None

    def capture(self, path: str) -> bool:
        """Copy the file's current bytes as the pre-change state."""
        try:
            stat = os.stat(path)
        except OSError:
            return False
        if stat.st_size > self.max_file_bytes:
            return False
        if self.store.shadow_count() >= self.max_files:
            return False
        if self.store.shadow_bytes() + stat.st_size > self.max_bytes:
            return False
        target = self._target(path)
        try:
            shutil.copy2(path, target)
        except OSError:
            return False
        self.store.shadow_put(path, target, stat.st_size, stat.st_mtime)
        return True

    def capture_missing(self, paths: Iterable[str], budget: int = 400) -> int:
        """Capture the files that have no copy yet, up to a per-call budget."""
        done = 0
        for path in paths:
            if done >= budget:
                break
            if self.store.shadow_get(path):
                continue
            if self.capture(path):
                done += 1
        return done

    def coverage(self, paths: Sequence[str]) -> Tuple[int, int]:
        have = sum(1 for p in paths if self.store.shadow_get(p))
        return have, len(paths)

    def release(self, paths: Iterable[str], burst_id: str, recovery_dir: str) -> List[Dict[str, Any]]:
        """Move the pre-change copies of `paths` into a recovery set."""
        os.makedirs(recovery_dir, exist_ok=True)
        saved: List[Dict[str, Any]] = []
        for path in paths:
            row = self.store.shadow_get(path)
            if not row:
                continue
            stored = row["shadow_path"]
            if not os.path.isfile(stored):
                self.store.shadow_delete(path)
                continue
            name = "%s__%s" % (uuid.uuid4().hex[:8], os.path.basename(path) or "file")
            target = os.path.join(recovery_dir, name)
            try:
                shutil.move(stored, target)
            except OSError:
                continue
            entry = self.store.recovery_add(burst_id, path, target, row.get("size") or 0)
            self.store.shadow_delete(path)
            saved.append(entry)
        return saved


# --------------------------------------------------------------------- guard

class RansomwareGuard:
    """The loop: snapshot, diff, sample writers, decide, act, record."""

    def __init__(self, cfg: Dict[str, Any], store, quarantine_dir: str,
                 on_detection=None, notifier=None, data_dir: Optional[str] = None):
        self.cfg = cfg
        self.store = store
        self.on_detection = on_detection
        self.notifier = notifier
        self.data_dir = os.path.abspath(data_dir or os.path.dirname(os.path.abspath(quarantine_dir)))
        self.shadow = ShadowStore(os.path.join(self.data_dir, SHADOW_DIR_NAME), store, cfg)
        self.recovery_dir = os.path.join(self.data_dir, RECOVERY_DIR_NAME)
        self.detector = BurstDetector(cfg)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._snapshot: Dict[str, FileState] = {}
        self._io: Dict[int, int] = {}
        self._suspended: Dict[int, Dict[str, Any]] = {}
        self.last_burst: Optional[Dict[str, Any]] = None
        self.last_error = ""
        self.cycles = 0
        self._primed = False

    # ------------------------------------------------------------- settings
    @property
    def conf(self) -> Dict[str, Any]:
        return self.cfg.get("ransomware") or {}

    @property
    def enabled(self) -> bool:
        return bool(self.conf.get("enabled", True))

    def watch_roots(self) -> List[str]:
        conf = self.conf
        home = os.path.expanduser("~")
        mapping = {
            "Documents": os.path.join(home, "Documents"),
            "Desktop": os.path.join(home, "Desktop"),
            "Downloads": os.path.join(home, "Downloads"),
        }
        names = conf.get("watch_folders") or ["Documents", "Desktop", "Downloads"]
        roots: List[str] = []
        for name in names:
            path = os.path.expandvars(os.path.expanduser(mapping.get(name, str(name))))
            if os.path.isdir(path) and path not in roots:
                roots.append(path)
        return roots

    def exclusions(self) -> List[str]:
        return [self.shadow.directory, self.recovery_dir]

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if not self.enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="ransomware-guard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        # Never leave a process we froze frozen.
        for pid in list(self._suspended):
            resume_process(pid)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # the guard must never take the agent down
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
            self._stop.wait(max(1, float(self.conf.get("poll_seconds", 2))))

    # ----------------------------------------------------------------- tick
    def tick(self, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """One cycle. Returns the burst record when this cycle fired."""
        from . import platform_win

        now = time.time() if now is None else now
        roots = self.watch_roots()
        current = snapshot_tree(roots, self.exclusions(),
                                max_files=int(self.conf.get("max_files", 50000)),
                                max_depth=int(self.conf.get("max_depth", 6)))
        processes = platform_win.list_processes()
        io_now = sample_write_bytes(list(processes.keys()))

        if not self._primed:
            self._snapshot = current
            self._io = io_now
            self.shadow.capture_missing(current.keys(), budget=int(self.conf.get("capture_budget", 400)))
            self._primed = True
            self.cycles += 1
            return None

        changes = diff_snapshots(self._snapshot, current)
        self.detector.add(changes, now)

        suspect = pick_suspect(
            self._io, io_now, processes,
            own_pids=[os.getpid(), os.getppid()],
            protected=self.protected_names(),
            min_writer_bytes=int(self.conf.get("min_writer_bytes", 16384)),
        )
        burst = self.detector.evaluate(write_bytes=int(suspect.get("written_bytes") or 0), now=now)

        # Keep a pre-change copy of anything that changed but had none yet, then
        # refresh the copies of files that did NOT change this cycle.
        changed_paths = []
        for change in changes:
            changed_paths.append(change.path)
        self.shadow.capture_missing(
            [p for p in changed_paths if p in self._snapshot],
            budget=int(self.conf.get("capture_budget", 400)),
        )
        unchanged = [p for p in current if p not in changed_paths]
        self.shadow.capture_missing(unchanged, budget=int(self.conf.get("capture_budget", 200)))

        record = None
        if burst:
            record = self._handle_burst(burst, suspect, processes)

        self._snapshot = current
        self._io = io_now
        self.cycles += 1
        return record

    def protected_names(self) -> List[str]:
        names = list(DEFAULT_PROTECTED)
        names.extend(str(x) for x in (self.conf.get("protected_processes") or []))
        return names

    # ---------------------------------------------------------------- burst
    def _handle_burst(self, burst: Burst, suspect: Dict[str, Any],
                      processes: Dict[int, Any]) -> Dict[str, Any]:
        burst_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        recovery_dir = os.path.join(self.recovery_dir, burst_id)
        saved = self.shadow.release(burst.paths, burst_id, recovery_dir)

        action = "monitored"
        detail = ""
        pid = int(suspect.get("pid") or 0)
        if not pid:
            detail = "no writer could be attributed"
        elif suspect.get("protected"):
            detail = "%s (pid %d) is on the protected list, left running" % (
                suspect.get("name") or "process", pid)
        elif suspect.get("protected_writer"):
            top = suspect["protected_writer"]
            detail = "%s (pid %d) wrote more but is protected; acted on %s (pid %d)" % (
                top.get("name") or "process", top.get("pid") or 0,
                suspect.get("name") or "process", pid)
        else:
            mode = str(self.conf.get("action", "suspend")).lower()
            if mode == "kill":
                ok, how = kill_process(pid)
                action = "blocked" if ok else "monitored"
                detail = "kill %s: %s" % (how, "ok" if ok else "failed")
            else:
                ok, how = suspend_process(pid)
                action = "blocked" if ok else "monitored"
                detail = "suspend %s: %s" % (how, "ok" if ok else "failed")
                if ok:
                    with self._lock:
                        self._suspended[pid] = {
                            "pid": pid, "name": suspect.get("name"),
                            "at": time.time(), "burst_id": burst_id,
                        }
                    if self.conf.get("kill_after_suspend"):
                        time.sleep(1.0)
                        killed, kill_how = kill_process(pid)
                        detail += "; then kill %s: %s" % (kill_how, "ok" if killed else "failed")

        record = {
            "burst_id": burst_id,
            "fired_at": burst.fired_at,
            "trigger": burst.trigger,
            "modified": burst.modified,
            "renamed": burst.renamed,
            "deleted": burst.deleted,
            "ext_changed": burst.ext_changed,
            "created": burst.created,
            "paths": burst.paths[:200],
            "suspect": suspect,
            "action": action,
            "action_detail": detail,
            "recovered_files": len(saved),
            "recovery": [{"id": item.get("id"), "original_path": item.get("original_path")} for item in saved[:200]],
        }
        self.store.kv_set("ransomware_last_burst", record)
        with self._lock:
            self.last_burst = record
        self._emit(record, saved)
        return record

    def _emit(self, record: Dict[str, Any], saved: List[Dict[str, Any]]) -> None:
        if not self.on_detection:
            return
        from .models import Detection

        suspect = record.get("suspect") or {}
        detail = "pid %s %s wrote %s; %s; %d file(s) recoverable" % (
            suspect.get("pid") or "?", suspect.get("name") or "",
            human_bytes(int(suspect.get("written_bytes") or 0)),
            record.get("trigger") or "", record.get("recovered_files") or 0)
        self.on_detection([Detection(
            rule_id="ransomware_behaviour",
            severity="critical",
            subject="ransomware behaviour: %s" % (record.get("trigger") or "mass change"),
            detail=detail,
            data={
                "action": record.get("action"),
                "burst_id": record.get("burst_id"),
                "trigger": record.get("trigger"),
                "suspect": suspect,
                "modified": record.get("modified"),
                "renamed": record.get("renamed"),
                "deleted": record.get("deleted"),
                "ext_changed": record.get("ext_changed"),
                "recovered_files": record.get("recovered_files"),
                "verdict": "malicious",
                "title_en": "Ransomware behaviour stopped",
                "title_ar": "تم إيقاف سلوك فدية",
            },
        )])

    # -------------------------------------------------------------- restore
    def recovery_sets(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self.store.recovery_list(limit)

    def restore(self, ids: Optional[Sequence[int]] = None) -> Dict[str, Any]:
        """Put the saved copies back. The current file is kept, not deleted.

        With no ids, every file that has not been restored yet is put back.
        """
        if ids is None:
            ids = [item["id"] for item in self.store.recovery_list(5000) if not item.get("restored_at")]
        restored: List[Dict[str, Any]] = []
        failed: List[Dict[str, Any]] = []
        for item in self.store.recovery_items(ids):
            if item.get("restored_at"):
                continue
            stored = item["stored_path"]
            target = item["original_path"]
            if not os.path.isfile(stored):
                failed.append({"id": item["id"], "path": target, "error": "copy is missing"})
                continue
            try:
                os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                if os.path.exists(target):
                    os.replace(target, target + ".before-restore")
                shutil.copy2(stored, target)
                self.store.recovery_mark_restored(item["id"], target)
                restored.append({"id": item["id"], "path": target})
            except OSError as exc:
                failed.append({"id": item["id"], "path": target, "error": str(exc)})
        if restored:
            # Re-baseline so the restore itself is not counted as a burst.
            self._snapshot = {}
            self._primed = False
            self.detector = BurstDetector(self.cfg)
        return {"restored": restored, "failed": failed}

    def resume(self, pid: Optional[int] = None) -> List[Dict[str, Any]]:
        """Let a suspended process continue (the operator's call, from the UI)."""
        out: List[Dict[str, Any]] = []
        with self._lock:
            targets = [pid] if pid else list(self._suspended)
        for target in targets:
            if not target:
                continue
            ok, how = resume_process(int(target))
            if ok:
                with self._lock:
                    self._suspended.pop(int(target), None)
            out.append({"pid": target, "ok": ok, "how": how})
        return out

    # ---------------------------------------------------------------- status
    def status(self) -> Dict[str, Any]:
        roots = self.watch_roots()
        try:
            have, total = self.shadow.coverage(list(self._snapshot.keys()))
        except Exception:
            have, total = 0, 0
        return {
            "enabled": self.enabled,
            "watching": bool(self._thread and self._thread.is_alive()),
            "folders": roots,
            "poll_seconds": float(self.conf.get("poll_seconds", 2)),
            "window_seconds": self.detector.window,
            "rename_threshold": self.detector.rename_threshold,
            "modify_threshold": self.detector.modify_threshold,
            "action": str(self.conf.get("action", "suspend")),
            "files_tracked": len(self._snapshot),
            "shadow_copies": have,
            "shadow_total": total,
            "shadow_dir": self.shadow.directory,
            "recovery_dir": self.recovery_dir,
            "recovery_pending": self.store.recovery_pending(),
            "suspended": list(self._suspended.values()),
            "cycles": self.cycles,
            "counts": self.detector.counts(),
            "last_burst": self.last_burst or self.store.kv_get("ransomware_last_burst"),
            "last_error": self.last_error,
        }
