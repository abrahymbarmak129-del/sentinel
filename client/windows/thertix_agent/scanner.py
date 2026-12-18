"""Content scanner: what a file actually contains, not just what it is named.

What this is, exactly: a signature and heuristic file scanner.

  * hash layer     - SHA-256 of the whole file, compared with a local list of
                     known-bad hashes (signatures.json, and an optional user
                     file the operator can extend);
  * content layer  - the first few MB read as text and matched against a fixed
                     set of rules that describe the shape of common droppers,
                     scripts, macro documents, autorun files and ransomware
                     staging commands;
  * structure layer- the file is checked against what its extension claims
                     (an .exe without a PE header is a script in disguise), and
                     archives are opened and their entries checked the same way;
  * defender layer - optional: if Windows Defender is installed, its command
                     line scanner is asked about the file. That one is a real
                     anti-virus engine; the other three layers are not.

This is not an anti-virus engine and it does not pretend to be. There is no
unpacker, no emulator, no cloud verdict and no zero-day protection. Every
finding records which layer produced it, and every result records which layers
ran, so nobody has to guess what a "clean" verdict covers.

Everything here is a pure function of a path plus the config, so the whole
scanner is unit tested on any operating system (tests/test_scanner.py).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

IS_WINDOWS = sys.platform.startswith("win")

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
BUILTIN_SIGNATURES = os.path.join(PACKAGE_DIR, "signatures.json")

DEFAULT_MAX_TEXT_BYTES = 8 * 1024 * 1024
ARCHIVE_EXTS = {".zip", ".jar", ".apk", ".war", ".whl", ".xpi", ".vsix"}
MACRO_EXTS = {".docm", ".dotm", ".xlsm", ".xlam", ".pptm", ".potm", ".sldm"}
EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".drv"}
SCRIPT_EXTS = {
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".wsh", ".hta", ".sh", ".py", ".rb", ".pl", ".php", ".asp", ".aspx", ".jsp",
}
MEDIA_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".tif", ".tiff",
    ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".flac", ".m4a", ".m4v",
    ".3gp", ".webm", ".pdf",
}

# Document extension followed by an executable one: invoice.pdf.exe
_DOC_EXTS = ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf",
             "jpg", "jpeg", "png", "gif", "csv", "zip", "rar", "7z", "mp3", "mp4")
_RUN_EXTS = ("exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe",
             "js", "jse", "wsf", "wsh", "hta", "lnk", "msi", "jar", "reg")
DOUBLE_EXT_RE = re.compile(
    r"\.(?:" + "|".join(_DOC_EXTS) + r")\.(?:" + "|".join(_RUN_EXTS) + r")$",
    re.IGNORECASE,
)

# --------------------------------------------------------------------- rules
# id, English title, Arabic title, severity, score, pattern
CONTENT_RULES: List[Tuple[str, str, str, str, int, str]] = [
    (
        "client_ps_download_cradle",
        "PowerShell downloads and runs remote code",
        "PowerShell ينزّل وينفّذ كود من الإنترنت",
        "high", 50,
        r"(downloadstring|downloaddata|downloadfile)\s*\(|invoke-webrequest[^\n]{0,80}(iex|invoke-expression)|"
        r"new-object\s+(net\.)?webclient",
    ),
    (
        "client_ps_encoded_command",
        "PowerShell with a base64 encoded command",
        "PowerShell بأمر مُرمّز base64",
        "high", 50,
        r"-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/]{40,}={0,2}",
    ),
    (
        "client_iex_from_base64",
        "Decodes a base64 blob and executes it",
        "يفكّ base64 وينفّذ الناتج",
        "high", 50,
        r"frombase64string[^\n]{0,200}(iex|invoke-expression|\[scriptblock\])|"
        r"\[scriptblock\]::create\(",
    ),
    (
        "client_hidden_window",
        "Runs a command with the window hidden",
        "يشغّل أمر بنافذة مخفية",
        "medium", 25,
        r"-(?:w|win|windowstyle)\s+hidden|createobject\(\"wscript\.shell\"\)[^\n]{0,80}\.run[^\n]{0,40},?\s*0",
    ),
    (
        "client_certutil_download",
        "certutil used to download or decode a payload",
        "certutil يُستخدم لتنزيل أو فك تشفير ملف",
        "high", 50,
        r"certutil(?:\.exe)?[^\n]{0,80}-(?:urlcache|decode|decodehex|split)",
    ),
    (
        "client_mshta_remote",
        "mshta runs a remote or script payload",
        "mshta يشغّل ملفاً بعيداً أو سكربت",
        "high", 50,
        r"mshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:|[^\s]+\.hta)",
    ),
    (
        "client_regsvr32_scrobj",
        "regsvr32 loads a remote scriptlet",
        "regsvr32 يحمّل سكربت من مصدر بعيد",
        "critical", 60,
        r"regsvr32(?:\.exe)?[^\n]{0,120}(?:/i:https?:|scrobj\.dll)",
    ),
    (
        "client_bitsadmin_transfer",
        "bitsadmin used as a download channel",
        "bitsadmin يُستخدم كقناة تنزيل",
        "high", 50,
        r"bitsadmin(?:\.exe)?[^\n]{0,120}(?:/transfer|/addfile)\s+\S+\s+https?:",
    ),
    (
        "client_rundll32_javascript",
        "rundll32 asked to run javascript or a url",
        "rundll32 مطلوب منه تشغيل جافاسكريبت أو رابط",
        "high", 50,
        r"rundll32(?:\.exe)?[^\n]{0,120}(?:javascript:|url\.dll|http://|https://)",
    ),
    (
        "client_wscript_shell_run",
        "Script starts another program through the shell object",
        "سكربت يشغّل برنامجاً آخر عبر كائن الشل",
        "medium", 35,
        r"createobject\(\s*\"wscript\.shell\"\s*\)[^\n]{0,200}\.run|"
        r"shell\.application\.shellexecute",
    ),
    (
        "client_hta_activex",
        "HTA page pulls in ActiveX or the shell object",
        "صفحة HTA تستدعي ActiveX أو كائن الشل",
        "high", 50,
        r"<hta:application|createobject\(\s*\"(?:wscript\.shell|shell\.application)\"",
    ),
    (
        "client_schtasks_persistence",
        "Schedules a task to run something later",
        "يضيف مهمة مجدولة لتشغيل شيء لاحقاً",
        "medium", 30,
        r"schtasks(?:\.exe)?[^\n]{0,120}/create",
    ),
    (
        "client_reg_run_persistence",
        "Adds a startup registry entry",
        "يضيف مدخل بدء تشغيل في الريجستري",
        "medium", 35,
        r"reg(?:\.exe)?\s+add[^\n]{0,200}currentversion\\run",
    ),
    (
        "client_shadow_copy_delete",
        "Deletes volume shadow copies",
        "يحذف نسخ الظل (shadow copies)",
        "critical", 65,
        r"vssadmin(?:\.exe)?[^\n]{0,80}delete[^\n]{0,40}shadows|wmic[^\n]{0,80}shadowcopy[^\n]{0,40}delete",
    ),
    (
        "client_recovery_disabled",
        "Turns off Windows recovery",
        "يعطّل استعادة الويندوز",
        "critical", 60,
        r"bcdedit[^\n]{0,120}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
    ),
    (
        "client_event_log_cleared",
        "Clears the Windows event log",
        "يمسح سجل أحداث الويندوز",
        "high", 50,
        r"wevtutil(?:\.exe)?[^\n]{0,60}cl\s|Clear-EventLog",
    ),
    (
        "client_autorun_inf",
        "autorun.inf that starts a program when the drive opens",
        "autorun.inf يشغّل برنامجاً عند فتح الفلاشة",
        "high", 55,
        r"^\s*\[autorun\][\s\S]{0,400}^\s*(?:open|shellexecute|shell\\open\\command)\s*=",
    ),
    (
        "client_url_in_script",
        "Script pulls a file over the network",
        "سكربت ينزّل ملفاً من الشبكة",
        "medium", 25,
        r"(?:bitsadmin|invoke-webrequest|start-bitstransfer|urlretrieve|urllib|wget|curl)\b[^\n]{0,120}https?://",
    ),
    (
        "client_powershell_in_link",
        "Shortcut that launches PowerShell",
        "اختصار يشغّل PowerShell",
        "high", 50,
        r"powershell(?:\.exe)?[^\n]{0,80}-(?:e|enc|encodedcommand|w|windowstyle|nop|noprofile)",
    ),
]

COMPILED_RULES = [
    (rid, en, ar, sev, score, re.compile(pattern, re.IGNORECASE | re.MULTILINE))
    for rid, en, ar, sev, score, pattern in CONTENT_RULES
]


def rules_for(cfg: Optional[Dict[str, Any]] = None) -> List[Tuple[str, str, str, str, int, "re.Pattern[str]"]]:
    """The content rules that are switched on. Each one can be turned off by id."""
    disabled = set(str(x) for x in ((cfg or {}).get("scanner") or {}).get("disabled_content_rules") or [])
    if not disabled:
        return COMPILED_RULES
    return [rule for rule in COMPILED_RULES if rule[0] not in disabled]

MACRO_MARKERS = re.compile(
    r"auto_?open|autoexec|document_open|workbook_open|auto_close|"
    r"shell|createobject|urlmon|lib\s*\"|declare\s+ptrsafe",
    re.IGNORECASE,
)


# ------------------------------------------------------------------- helpers

def sha256_of(path: str, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def has_double_extension(name: str) -> bool:
    return bool(DOUBLE_EXT_RE.search(name or ""))


def extension_of(name: str) -> str:
    return os.path.splitext(name or "")[1].lower()


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "ignore")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "ignore")
    # UTF-16 without a BOM still shows up as NUL bytes every other character.
    if data[:400].count(b"\x00") > 40:
        try:
            return data.decode("utf-16-le", "ignore")
        except Exception:
            pass
    return data.decode("utf-8", "ignore")


def _read_text(path: str, limit: int) -> Tuple[str, bool]:
    """Text of the file, up to `limit` bytes. Returns (text, truncated)."""
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    truncated = len(data) > limit
    if truncated:
        data = data[:limit]
    return _decode(data), truncated


def _finding(rid: str, title_en: str, title_ar: str, severity: str, score: int,
             layer: str, evidence: str) -> Dict[str, Any]:
    return {
        "id": rid,
        "title_en": title_en,
        "title_ar": title_ar,
        "severity": severity,
        "score": int(score),
        "layer": layer,
        "evidence": " ".join((evidence or "").split())[:240],
    }


# --------------------------------------------------------------- signatures

_SIGNATURE_CACHE: Dict[str, Any] = {"key": None, "data": None}


def load_signatures(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Built in hashes plus, if configured, the operator's own file."""
    cfg = cfg or {}
    extra = ((cfg.get("scanner") or {}).get("signature_file") or "").strip()
    key = (BUILTIN_SIGNATURES, extra)
    if _SIGNATURE_CACHE["key"] == key and _SIGNATURE_CACHE["data"] is not None:
        return _SIGNATURE_CACHE["data"]
    merged: Dict[str, Any] = {"version": "unknown", "hashes": {}, "needles": []}
    for path in [BUILTIN_SIGNATURES, os.path.expandvars(os.path.expanduser(extra)) if extra else ""]:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        merged["version"] = data.get("version") or merged["version"]
        for digest, meta in (data.get("hashes") or {}).items():
            merged["hashes"][str(digest).lower()] = meta
        for needle in (data.get("needles") or []):
            merged["needles"].append(needle)
    _SIGNATURE_CACHE["key"] = key
    _SIGNATURE_CACHE["data"] = merged
    return merged


# ----------------------------------------------------------------- defender

def defender_path() -> str:
    """Path to MpCmdRun.exe when Windows Defender is installed, else ""."""
    if not IS_WINDOWS:
        return ""
    candidates: List[str] = []
    program_files = os.environ.get("ProgramFiles") or r"C:\Program Files"
    candidates.append(os.path.join(program_files, "Windows Defender", "MpCmdRun.exe"))
    platform_root = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                                 "Microsoft", "Windows Defender", "Platform")
    try:
        versions = sorted(os.listdir(platform_root), reverse=True)
    except OSError:
        versions = []
    for version in versions:
        candidates.append(os.path.join(platform_root, version, "MpCmdRun.exe"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return ""


def defender_scan(path: str, timeout: int = 90) -> Dict[str, Any]:
    """Ask Windows Defender about one file. Returns {"ran":bool, ...}."""
    exe = defender_path()
    if not exe:
        return {"ran": False, "reason": "Windows Defender is not installed"}
    cmd = [exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
            creationflags=0x08000000 if IS_WINDOWS else 0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ran": False, "reason": "%s: %s" % (type(exc).__name__, exc)}
    output = " ".join(((proc.stdout or "") + " " + (proc.stderr or "")).split())[:400]
    # Documented exit codes: 0 no threat, 2 threat found.
    if proc.returncode == 2:
        return {"ran": True, "threat": True, "code": 2, "output": output}
    if proc.returncode == 0:
        return {"ran": True, "threat": False, "code": 0, "output": output}
    return {"ran": False, "reason": "exit %s: %s" % (proc.returncode, output), "code": proc.returncode}


# ------------------------------------------------------------------ archives

def _scan_archive(path: str, limit: int, cfg: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist()[:2000]:
                name = info.filename
                if has_double_extension(name):
                    findings.append(_finding(
                        "client_archive_double_extension",
                        "Archive contains a file with a double extension",
                        "الأرشيف يحتوي ملفاً بامتداد مزدوج",
                        "high", 40, "archive", name,
                    ))
                if info.file_size == 0 or info.file_size > 1024 * 1024:
                    continue
                if extension_of(name) not in (SCRIPT_EXTS | {".txt", ".inf", ".lnk", ".xml", ".html", ".htm"}):
                    continue
                try:
                    with archive.open(info) as member:
                        text = _decode(member.read(1024 * 1024))
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                for rid, en, ar, sev, score, pattern in rules_for(cfg):
                    match = pattern.search(text)
                    if match:
                        findings.append(_finding(
                            rid, en + " (inside an archive)", ar + " (داخل الأرشيف)",
                            sev, score, "archive", "%s -> %s" % (name, match.group(0)),
                        ))
                        break
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return findings
    return findings


def _scan_macro_document(path: str) -> List[Dict[str, Any]]:
    """A macro document is a zip; vbaProject.bin holds the macro source names."""
    findings: List[Dict[str, Any]] = []
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            macro_parts = [n for n in names if n.lower().endswith("vbaproject.bin")]
            if not macro_parts:
                return findings
            findings.append(_finding(
                "client_macro_present",
                "Macro enabled document with VBA code",
                "مستند به ماكرو VBA",
                "low", 10, "structure", ", ".join(macro_parts[:3]),
            ))
            for part in macro_parts[:3]:
                try:
                    with archive.open(part) as member:
                        blob = member.read(2 * 1024 * 1024)
                except (OSError, RuntimeError):
                    continue
                text = blob.decode("latin-1", "ignore")
                match = MACRO_MARKERS.search(text)
                if match:
                    findings.append(_finding(
                        "client_macro_autoexec",
                        "Macro runs itself when the document opens",
                        "ماكرو يعمل تلقائياً عند فتح المستند",
                        "high", 50, "content", "%s: %s" % (part, match.group(0)),
                    ))
                    break
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return findings
    return findings


# --------------------------------------------------------------- the scanner

def _thresholds(cfg: Optional[Dict[str, Any]]) -> Tuple[int, int]:
    scanner_cfg = (cfg or {}).get("scanner") or {}
    block = int(scanner_cfg.get("block_score", 50))
    warn = int(scanner_cfg.get("warn_score", 25))
    return block, warn


def verdict_for(findings: List[Dict[str, Any]], cfg: Optional[Dict[str, Any]] = None) -> Tuple[str, int]:
    """malicious | suspicious | clean, plus the total score."""
    block, warn = _thresholds(cfg)
    score = sum(int(f.get("score") or 0) for f in findings)
    if any(f.get("id") == "client_hash_signature" for f in findings):
        return "malicious", min(max(score, 100), 100)
    if score >= block:
        return "malicious", min(score, 100)
    if score >= warn:
        return "suspicious", score
    return "clean", score


def scan_file(path: str, cfg: Optional[Dict[str, Any]] = None,
              use_defender: Optional[bool] = None) -> Dict[str, Any]:
    """Scan one file. Always returns a result dict; never raises for file errors."""
    cfg = cfg or {}
    scanner_cfg = cfg.get("scanner") or {}
    started = time.time()
    result: Dict[str, Any] = {
        "path": os.path.abspath(path) if path else "",
        "name": os.path.basename(path or ""),
        "size": 0,
        "sha256": "",
        "verdict": "error",
        "score": 0,
        "findings": [],
        "layers": [],
        "notes": [],
        "scanned_at": started,
        "duration_ms": 0,
    }
    if not path or not os.path.isfile(path):
        result["notes"].append("not a file")
        return result
    if scanner_cfg.get("enabled", True) is False:
        result["verdict"] = "clean"
        result["notes"].append("content scanning is switched off in the config")
        return result
    try:
        result["size"] = os.path.getsize(path)
    except OSError as exc:
        result["notes"].append("cannot read size: %s" % exc)
        return result

    max_bytes = int(scanner_cfg.get("max_scan_bytes") or DEFAULT_MAX_TEXT_BYTES)
    findings: List[Dict[str, Any]] = []
    ext = extension_of(result["name"])

    # 1. name based
    if has_double_extension(result["name"]):
        findings.append(_finding(
            "client_double_extension",
            "Name looks like a document but runs as a program",
            "الاسم يبدو كمستند لكنه ملف تنفيذي",
            "high", 50, "structure", result["name"],
        ))

    # 2. hash
    try:
        result["sha256"] = sha256_of(path)
        result["layers"].append("hash")
    except OSError as exc:
        result["notes"].append("cannot hash: %s" % exc)
    if result["sha256"]:
        signatures = load_signatures(cfg)
        hit = signatures["hashes"].get(result["sha256"].lower())
        if hit:
            findings.append(_finding(
                "client_hash_signature",
                "Hash matches a known bad signature (%s)" % (hit.get("name") or "signature"),
                "البصمة مطابقة لتوقيع خبيث معروف (%s)" % (hit.get("name") or "توقيع"),
                hit.get("severity") or "critical", 100, "hash",
                result["sha256"],
            ))
        for needle in signatures.get("needles") or []:
            value = str(needle.get("needle") or "")
            if not value:
                continue
            try:
                with open(path, "rb") as fh:
                    blob = fh.read(min(result["size"], max_bytes))
            except OSError:
                break
            if value.encode("latin-1", "ignore") in blob:
                findings.append(_finding(
                    "client_hash_signature",
                    "File contains a known bad marker (%s)" % (needle.get("name") or "marker"),
                    "الملف يحتوي علامة خبيثة معروفة (%s)" % (needle.get("name") or "علامة"),
                    needle.get("severity") or "critical", 100, "hash",
                    needle.get("name") or "",
                ))
                break

    # 3. content
    truncated = False
    if result["size"] > 0:
        try:
            text, truncated = _read_text(path, max_bytes)
            result["layers"].append("content")
        except OSError as exc:
            text = ""
            result["notes"].append("cannot read content: %s" % exc)
        if text:
            for rid, en, ar, sev, score, pattern in rules_for(cfg):
                match = pattern.search(text)
                if match:
                    findings.append(_finding(rid, en, ar, sev, score, "content", match.group(0)))
    if truncated:
        result["notes"].append("content scanned up to %d bytes" % max_bytes)

    # 4. structure
    if ext in EXECUTABLE_EXTS and result["size"] > 0:
        try:
            with open(path, "rb") as fh:
                head = fh.read(2)
            result["layers"].append("structure")
            if head != b"MZ":
                findings.append(_finding(
                    "client_fake_pe",
                    "File claims to be a program but is not one",
                    "الملف يدّعي أنه برنامج وهو ليس كذلك",
                    "high", 50, "structure",
                    "extension %s, header %r" % (ext, head),
                ))
        except OSError:
            pass

    # 5. archives and macro documents
    if ext in ARCHIVE_EXTS:
        findings.extend(_scan_archive(path, max_bytes, cfg))
        result["layers"].append("archive")
    if ext in MACRO_EXTS:
        findings.extend(_scan_macro_document(path))
        result["layers"].append("archive")

    # 6. defender, if asked and available
    want_defender = scanner_cfg.get("use_defender", True) if use_defender is None else use_defender
    if want_defender:
        outcome = defender_scan(path, timeout=int(scanner_cfg.get("defender_timeout_seconds", 90)))
        if outcome.get("ran"):
            result["layers"].append("defender")
            if outcome.get("threat"):
                findings.append(_finding(
                    "client_defender_threat",
                    "Windows Defender reports this file as a threat",
                    "ويندوز ديفندر يعتبر هذا الملف خطراً",
                    "critical", 100, "defender", outcome.get("output") or "",
                ))
        else:
            result["notes"].append("defender: %s" % (outcome.get("reason") or "not run"))

    # One entry per rule id: the hash hit and the marker hit are the same fact.
    unique: List[Dict[str, Any]] = []
    seen_ids = set()
    for finding in findings:
        if finding["id"] in seen_ids:
            continue
        seen_ids.add(finding["id"])
        unique.append(finding)

    verdict, score = verdict_for(unique, cfg)
    result["findings"] = unique
    result["verdict"] = verdict
    result["score"] = score
    result["duration_ms"] = int((time.time() - started) * 1000)
    return result


def severity_for_verdict(result: Dict[str, Any]) -> str:
    if result.get("verdict") != "malicious":
        return "medium" if result.get("verdict") == "suspicious" else "low"
    if any((f.get("severity") or "") == "critical" for f in result.get("findings") or []):
        return "critical"
    return "high"


def should_hash(ext: str, cfg: Optional[Dict[str, Any]] = None) -> bool:
    """Media and office files are counted but not hashed unless asked."""
    scanner_cfg = (cfg or {}).get("scanner") or {}
    if scanner_cfg.get("hash_media"):
        return True
    return ext not in MEDIA_EXTS


def scan_tree(root: str, cfg: Optional[Dict[str, Any]] = None,
              max_files: Optional[int] = None,
              max_seconds: Optional[float] = None,
              use_defender: Optional[bool] = None) -> Dict[str, Any]:
    """Scan a folder (or a drive) with hard limits so a big stick cannot hang it."""
    cfg = cfg or {}
    scanner_cfg = cfg.get("scanner") or {}
    max_files = int(max_files if max_files is not None else scanner_cfg.get("tree_max_files", 3000))
    max_seconds = float(max_seconds if max_seconds is not None else scanner_cfg.get("tree_max_seconds", 120))
    started = time.time()
    summary: Dict[str, Any] = {
        "root": os.path.abspath(root) if root else "",
        "files_seen": 0,
        "files_scanned": 0,
        "files_skipped": 0,
        "malicious": [],
        "suspicious": [],
        "errors": [],
        "stopped_early": "",
        "duration_ms": 0,
        "scanned_at": started,
    }
    if not root or not os.path.isdir(root):
        summary["errors"].append("not a folder")
        return summary
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not d.startswith("$")]
        for name in filenames:
            summary["files_seen"] += 1
            if summary["files_scanned"] >= max_files:
                summary["stopped_early"] = "file limit reached (%d)" % max_files
                break
            if time.time() - started > max_seconds:
                summary["stopped_early"] = "time limit reached (%.0fs)" % max_seconds
                break
            path = os.path.join(dirpath, name)
            if not should_hash(extension_of(name), cfg):
                summary["files_skipped"] += 1
                continue
            try:
                result = scan_file(path, cfg, use_defender=False)
            except OSError as exc:
                summary["errors"].append("%s: %s" % (path, exc))
                continue
            summary["files_scanned"] += 1
            if result["verdict"] == "malicious":
                summary["malicious"].append(result)
            elif result["verdict"] == "suspicious":
                summary["suspicious"].append(result)
        if summary["stopped_early"]:
            break
    # One Defender pass over the whole folder is far cheaper than one per file.
    if use_defender is not False and (scanner_cfg.get("use_defender", True)) and IS_WINDOWS:
        outcome = defender_scan(summary["root"], timeout=int(scanner_cfg.get("defender_timeout_seconds", 90)))
        summary["defender"] = outcome
        if outcome.get("threat"):
            summary["malicious"].append({
                "path": summary["root"],
                "name": os.path.basename(summary["root"].rstrip("\\/")),
                "verdict": "malicious",
                "score": 100,
                "findings": [_finding(
                    "client_defender_threat",
                    "Windows Defender reports a threat in this folder",
                    "ويندوز ديفندر وجد خطراً في هذا المجلد",
                    "critical", 100, "defender", outcome.get("output") or "",
                )],
                "layers": ["defender"],
                "notes": [],
            })
    summary["duration_ms"] = int((time.time() - started) * 1000)
    return summary
