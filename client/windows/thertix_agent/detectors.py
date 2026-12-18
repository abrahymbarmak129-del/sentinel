"""The detection engine.

Everything in this module is a pure function of plain records, so it can be
unit tested anywhere (see tests/test_detectors.py). Collectors gather the
records; this module decides what is suspicious.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from .models import Detection, FileInfo, NetConn, ProcessInfo
from .rules import RULES_BY_ID, severity_rank

# --------------------------------------------------------------------- constants

SYSTEM_PROCESS_NAMES: Set[str] = {
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "svchost.exe", "spoolsv.exe", "explorer.exe", "taskhostw.exe",
    "dwm.exe", "conhost.exe", "fontdrvhost.exe", "lsaiso.exe", "sihost.exe",
    "runtimebroker.exe", "searchindexer.exe", "securityhealthservice.exe",
}

SYSTEM_PROCESS_ALLOWED_DIRS: Sequence[str] = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\winsxs\\",
    "\\windows\\",
)

TEMP_HINTS: Sequence[str] = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\programdata\\temp\\",
    "\\appdata\\local\\microsoft\\windows\\inetcache\\",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
)

EXECUTABLE_EXTS: Set[str] = {
    ".exe", ".msi", ".scr", ".com", ".pif", ".cpl", ".jar", ".msix", ".appx",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".reg", ".chm", ".iso", ".img", ".vhd",
}

SCRIPT_EXTS: Set[str] = {
    ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".scr",
}

MACRO_EXTS: Set[str] = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}

DOCUMENT_EXTS: Set[str] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".csv", ".zip", ".rar",
    ".7z", ".mp3", ".mp4", ".avi", ".mkv", ".html", ".htm", ".xml", ".json",
    ".svg", ".heic", ".mov", ".wav", ".odt", ".epub",
}

DOUBLE_EXT_RE = re.compile(
    r"\.(?:" + "|".join(e.lstrip(".") for e in sorted(DOCUMENT_EXTS)) + r")"
    r"\.(?:" + "|".join(e.lstrip(".") for e in sorted(EXECUTABLE_EXTS)) + r")$",
    re.IGNORECASE,
)

BROWSER_NAMES: Set[str] = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "iexplore.exe", "arc.exe", "chromium.exe",
    "chrome", "firefox", "chromium", "brave",
}

LOLBINS: Dict[str, Sequence[str]] = {
    "mshta.exe": ("http://", "https://", "javascript:", "vbscript:", ".hta"),
    "regsvr32.exe": ("http://", "https://", "/i:", "scrobj", ".dll", "javascript:"),
    "rundll32.exe": ("javascript:", "http://", "https://", "shell32", ".dll,"),
    "certutil.exe": ("-urlcache", "-decode", "-decodehex", "-split", "http://", "https://"),
    "bitsadmin.exe": ("/transfer", "/addfile", "http://", "https://"),
    "wscript.exe": ("http://", "https://", ".js", ".vbs", ".jse"),
    "cscript.exe": ("http://", "https://", ".js", ".vbs", ".jse"),
    "installutil.exe": ("/logfile=", "/u ", "http://"),
    "msbuild.exe": (".xml", "http://", "https://"),
    "forfiles.exe": ("/c", "cmd /c"),
}

PS_ENCODED_RE = re.compile(r"-(?:e|ec|enc|enco|encod|encode|encoded|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
PS_HIDDEN_RE = re.compile(r"-(?:w|win|windowstyle)\s+hidden", re.IGNORECASE)
PS_CRADLE_RE = re.compile(
    r"downloadstring|downloaddata|downloadfile|invoke-expression|\biex\b|frombase64string|"
    r"net\.webclient|start-bitstransfer|invoke-webrequest|curl\s+http",
    re.IGNORECASE,
)


# ----------------------------------------------------------------------- helpers

def _norm(path: str) -> str:
    return (path or "").replace("/", "\\").lower()


def is_temp_or_unusual_path(path: str) -> bool:
    p = _norm(path)
    if not p:
        return False
    return any(hint in p for hint in TEMP_HINTS)


def is_program_files_path(path: str) -> bool:
    p = _norm(path)
    return ("\\program files" in p) or ("\\program files (x86)" in p) or p.startswith("c:\\windows\\")


def is_user_folder(path: str, folders: Iterable[str]) -> bool:
    p = _norm(path)
    if "\\downloads\\" in p or p.endswith("\\downloads"):
        return True
    if "\\desktop\\" in p:
        return True
    if "\\documents\\" in p:
        return True
    if is_temp_or_unusual_path(path):
        return True
    for folder in folders:
        if _norm(folder) and _norm(folder) in p:
            return True
    return False


def file_extension(name: str) -> str:
    return os.path.splitext(name or "")[1].lower()


def has_double_extension(name: str) -> bool:
    return bool(DOUBLE_EXT_RE.search(name or ""))


def apply_policy(detections: List[Detection], cfg: Dict[str, Any]) -> List[Detection]:
    """Drop disabled rules and apply the user's severity overrides."""
    detection_cfg = cfg.get("detection") or {}
    disabled = set(detection_cfg.get("disabled_rules") or [])
    overrides = detection_cfg.get("severity_overrides") or {}
    out: List[Detection] = []
    for det in detections:
        if det.rule_id in disabled:
            continue
        if det.rule_id in overrides and overrides[det.rule_id]:
            det.severity = str(overrides[det.rule_id])
        if det.rule_id in RULES_BY_ID:
            det.ts = det.ts or time.time()
            out.append(det)
    return out


# ------------------------------------------------------------------- process checks

def check_process(proc: ProcessInfo, cfg: Optional[Dict[str, Any]] = None) -> List[Detection]:
    cfg = cfg or {}
    out: List[Detection] = []
    name = (proc.name or os.path.basename(proc.exe_path or "")).lower()
    exe = proc.exe_path or ""
    cmd = proc.cmdline or ""

    # 1. Process launched from a temp, download or public folder.
    if exe and is_temp_or_unusual_path(exe):
        out.append(Detection(
            rule_id="proc_unusual_path",
            severity="high",
            subject=proc.name or exe,
            detail=exe,
            pid=proc.pid,
            data=proc.as_dict(),
        ))

    # 2. A system process name running from anywhere but the system folders.
    if name in SYSTEM_PROCESS_NAMES and exe and not any(d in _norm(exe) for d in SYSTEM_PROCESS_ALLOWED_DIRS):
        out.append(Detection(
            rule_id="proc_masquerade",
            severity="critical",
            subject=proc.name or name,
            detail=exe,
            pid=proc.pid,
            data=proc.as_dict(),
        ))

    # 3. Encoded or hidden PowerShell.
    if name in ("powershell.exe", "pwsh.exe", "powershell_ise.exe"):
        encoded = PS_ENCODED_RE.search(cmd)
        cradle = PS_CRADLE_RE.search(cmd)
        hidden = PS_HIDDEN_RE.search(cmd)
        if encoded or cradle or (hidden and ("-command" in cmd.lower() or "-c " in cmd.lower())):
            severity = "critical" if (encoded and cradle) else "high"
            out.append(Detection(
                rule_id="proc_encoded_powershell",
                severity=severity,
                subject=proc.name,
                detail=_summarise_cmd(cmd),
                pid=proc.pid,
                data=dict(proc.as_dict(), encoded=bool(encoded), download_cradle=bool(cradle)),
            ))

    # 4. Living off the land binaries pointed at remote or scripted content.
    triggers = LOLBINS.get(name)
    if triggers:
        low = cmd.lower()
        if any(t in low for t in triggers):
            out.append(Detection(
                rule_id="proc_lolbin",
                severity="high",
                subject=proc.name,
                detail=_summarise_cmd(cmd),
                pid=proc.pid,
                data=proc.as_dict(),
            ))
    return out


def _summarise_cmd(cmd: str, limit: int = 220) -> str:
    cmd = " ".join((cmd or "").split())
    if len(cmd) > limit:
        return cmd[:limit] + "..."
    return cmd


# ------------------------------------------------------------------- network checks

def check_connection(conn: NetConn, proc: Optional[ProcessInfo], cfg: Dict[str, Any]) -> List[Detection]:
    detection_cfg = cfg.get("detection") or {}
    allowed = set(int(p) for p in (detection_cfg.get("allowed_ports") or []))
    trusted = set(n.lower() for n in (detection_cfg.get("trusted_processes") or []))
    if conn.state and conn.state.upper() not in ("ESTABLISHED", "SYN_SENT", "SYN_RECV", "LISTEN", "UNKNOWN"):
        return []
    port = int(conn.remote_port or 0)
    if port == 0 or port in allowed:
        return []
    if port > 1024 and port in allowed:
        return []

    name = (conn.process_name or (proc.name if proc else "") or "").lower()
    path = conn.process_path or (proc.exe_path if proc else "") or ""
    if name in trusted and port in allowed:
        return []

    suspicious_path = bool(path) and is_temp_or_unusual_path(path)
    out: List[Detection] = []
    if suspicious_path:
        out.append(Detection(
            rule_id="net_unusual_process",
            severity="high",
            subject=name or path,
            detail="%s:%s" % (conn.remote_host, port),
            pid=conn.pid,
            data={"remote": conn.remote_host, "port": port, "process_path": path, "proto": conn.proto},
        ))
    else:
        out.append(Detection(
            rule_id="net_unusual_port",
            severity="medium",
            subject=name or ("pid %d" % conn.pid),
            detail="%s:%s" % (conn.remote_host, port),
            pid=conn.pid,
            data={"remote": conn.remote_host, "port": port, "process_path": path, "proto": conn.proto},
        ))
    return out


# ---------------------------------------------------------------------- file checks

def check_file(info: FileInfo, cfg: Dict[str, Any], browser_running: bool = False) -> List[Detection]:
    agent_cfg = cfg.get("agent") or {}
    folders = agent_cfg.get("watch_folders") or []
    name = info.name or os.path.basename(info.path or "")
    ext = (info.ext or file_extension(name)).lower()
    out: List[Detection] = []
    in_user_folder = is_user_folder(info.path, folders)

    if has_double_extension(name):
        out.append(Detection(
            rule_id="file_double_extension",
            severity="high",
            subject=name,
            detail=info.path,
            file_path=info.path,
            data={"size": info.size, "sha256": info.sha256},
        ))

    if in_user_folder and ext in EXECUTABLE_EXTS:
        out.append(Detection(
            rule_id="file_executable_in_user_folder",
            severity="medium",
            subject=name,
            detail=info.path,
            file_path=info.path,
            data={"size": info.size, "sha256": info.sha256, "origin": info.origin},
        ))

    if in_user_folder and ext in SCRIPT_EXTS and (browser_running or info.origin == "browser"):
        out.append(Detection(
            rule_id="file_browser_dropped_script",
            severity="high",
            subject=name,
            detail=info.path,
            file_path=info.path,
            data={"size": info.size, "sha256": info.sha256, "browser_running": browser_running},
        ))

    if in_user_folder and ext in MACRO_EXTS:
        out.append(Detection(
            rule_id="file_macro_document",
            severity="low",
            subject=name,
            detail=info.path,
            file_path=info.path,
            data={"size": info.size},
        ))
    return out


# --------------------------------------------------------------- startup entries

def check_autoruns(current: Sequence[str], baseline: Sequence[str]) -> List[Detection]:
    known = set(baseline or [])
    out: List[Detection] = []
    for entry in current:
        if entry not in known:
            out.append(Detection(
                rule_id="proc_new_autorun",
                severity="medium",
                subject=os.path.basename(entry.split("|")[0].strip('"')) or entry,
                detail=entry,
                data={"entry": entry},
            ))
    return out


def detection_to_event(det: Detection, lang: str = "en") -> Dict[str, Any]:
    from .rules import rule_title

    return {
        "ts": det.ts or time.time(),
        "rule_id": det.rule_id,
        "severity": det.severity,
        "subject": det.subject,
        "detail": det.detail,
        "data": dict(det.data, title_en=RULES_BY_ID.get(det.rule_id, {}).get("title_en", det.rule_id),
                     title_ar=RULES_BY_ID.get(det.rule_id, {}).get("title_ar", det.rule_id),
                     lang=lang),
        "file_path": det.file_path,
        "pid": det.pid,
    }


def should_quarantine(det: Detection, cfg: Dict[str, Any]) -> bool:
    """Only files, only at or above the configured severity, never system paths."""
    if not det.file_path:
        return False
    agent_cfg = cfg.get("agent") or {}
    threshold = str(agent_cfg.get("quarantine_min_severity") or "high")
    if severity_rank(det.severity) < severity_rank(threshold):
        return False
    path = det.file_path
    if not os.path.exists(path):
        return False
    if is_program_files_path(path):
        return False
    if _norm(path).startswith(_norm(os.environ.get("WINDIR", "C:\\Windows"))):
        return False
    try:
        size = os.path.getsize(path)
    except OSError:
        return False
    max_bytes = int((cfg.get("detection") or {}).get("max_file_bytes") or 0)
    if max_bytes and size > max_bytes:
        return False
    return True
