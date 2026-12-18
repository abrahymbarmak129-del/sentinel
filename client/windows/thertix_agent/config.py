"""Configuration loading, saving and secret handling.

Rules this module enforces:
  * the ingest token is never written to logs, never returned by the local UI
    and never bundled with the app;
  * the token is read from the environment variable named in the config, or
    from the local config file, and the environment wins;
  * every path is expanded for the current user at runtime.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import threading
from typing import Any, Dict, Optional

APP_DIR_NAME = "Thertix"

DEFAULTS: Dict[str, Any] = {
    "platform": {
        # The Thertix project. The publishable key is the public client key,
        # not a secret; the signed in user's JWT does the authorising.
        "base_url": "https://dxvzkmrxzuouzadqppor.supabase.co",
        "publishable_key": "sb_publishable_wI5SEDOzmyE5uTRl7aSElg_cc6nyGEV",
        # Open access: the agent syncs with the publishable key alone, so the
        # app opens and works with no sign-in, no password and no account step.
        # Set this to false to put the email and password sign-in back.
        "open_access": True,
        "events_table": "security_events",
        "auth_email": "",
        "device_name": "",
        "sync_interval_seconds": 60,
        "batch_size": 50,
    },
    "agent": {
        "scan_interval_seconds": 20,
        "file_scan_interval_seconds": 30,
        "watch_folders": ["Downloads", "Desktop", "Documents", "Temp"],
        "quarantine_min_severity": "high",
        "notify": True,
        "notify_min_severity": "medium",
        "open_ui_on_start": True,
        "ui_port": 8787,
        "language": "en",
    },
    "detection": {
        "disabled_rules": [],
        "severity_overrides": {},
        "allowed_ports": [80, 443, 53, 123, 22, 25, 465, 587, 993, 995, 143, 8080, 8443, 3478, 5222, 5223, 5228, 993],
        "trusted_processes": [
            "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
            "smss.exe", "wininit.exe", "explorer.exe", "taskhostw.exe", "dwm.exe",
            "system", "registry", "msmpeng.exe", "securityhealthservice.exe",
            "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
            "code.exe", "onedrive.exe", "teams.exe", "spotify.exe", "discord.exe",
            "steam.exe", "svchost", "backgroundtaskhost.exe", "searchapp.exe",
        ],
        "max_file_bytes": 268435456,
    },
    "scanner": {
        # Content scanning: hash + content + structure layers, plus Windows
        # Defender when it is installed. See scanner.py for what each layer
        # really proves, and README.md for what this is not.
        "enabled": True,
        "use_defender": True,
        "defender_timeout_seconds": 90,
        "max_scan_bytes": 8388608,
        # At or above block_score a file is malicious, at or above warn_score it
        # is suspicious. One signature hit is always malicious.
        "block_score": 50,
        "warn_score": 25,
        "hash_media": False,
        "tree_max_files": 3000,
        "tree_max_seconds": 120,
        "signature_file": "",
        "disabled_content_rules": [],
        "auto_scan_new_files": True,
    },
    "usb": {
        "enabled": True,
        "poll_seconds": 2,
        "auto_scan": True,
        "scan_on_start": True,
        "block_malicious": True,
        "block_suspicious": False,
        "block_autorun": True,
        "max_files": 3000,
        "max_seconds": 120,
        "use_defender": True,
        "include_fixed": False,
    },
    "ransomware": {
        # Behaviour guard: mass modification or renaming in the watched folders
        # is treated as encryption while it happens. See ransomware.py.
        "enabled": True,
        "watch_folders": ["Documents", "Desktop", "Downloads"],
        "poll_seconds": 2,
        "window_seconds": 10,
        # renames or extension changes inside the window: the strong signal
        "rename_threshold": 10,
        # plain modifications inside the window, only with a big writer
        "modify_threshold": 30,
        "write_bytes_threshold": 4194304,
        "min_writer_bytes": 16384,
        "cooldown_seconds": 120,
        # suspend is reversible; kill is not
        "action": "suspend",
        "kill_after_suspend": False,
        "protected_processes": [],
        "max_files": 50000,
        "max_depth": 6,
        "capture_budget": 400,
        "shadow_max_files": 20000,
        "shadow_max_bytes": 1073741824,
        "shadow_max_file_bytes": 20971520,
    },
    "ingest": {
        # The route the gateway already uses: {project}/functions/v1/ingest
        # with the project's service key. Keep the key in the environment
        # (THERTIX_INGEST_TOKEN) or paste it once in the local UI.
        "enabled": True,
        "url": "",
        "token_env": "THERTIX_INGEST_TOKEN",
        "token": "",
        "device_name": "",
        "interval_seconds": 15,
        "batch_size": 20,
    },
    "reputation": {
        "enabled": False,
        "provider": "virustotal",
        "api_key_env": "THERTIX_VT_API_KEY",
        "cache_ttl_hours": 168,
        "timeout_seconds": 10,
    },
}

_LOCK = threading.RLock()
_CONFIG: Optional[Dict[str, Any]] = None
_CONFIG_PATH: Optional[str] = None


def app_data_dir() -> str:
    """Writable per-user directory for config, database and quarantine."""
    override = os.environ.get("THERTIX_DATA_DIR")
    if override:
        return os.path.abspath(override)
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
        return os.path.join(base, APP_DIR_NAME)
    if sys.platform == "darwin":
        return os.path.join(os.path.expanduser("~"), "Library", "Application Support", APP_DIR_NAME)
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, APP_DIR_NAME)


def project_dir() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def config_path() -> str:
    env = os.environ.get("THERTIX_CONFIG")
    if env:
        return os.path.abspath(env)
    # A config.json next to the launcher wins, so a student can keep the app
    # self contained on a USB stick or in a folder.
    local = os.path.join(project_dir(), "config.json")
    if os.path.exists(local):
        return local
    return os.path.join(app_data_dir(), "config.json")


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _env_overrides(cfg: Dict[str, Any]) -> Dict[str, Any]:
    env = os.environ
    if env.get("THERTIX_BASE_URL"):
        cfg["platform"]["base_url"] = env["THERTIX_BASE_URL"]
    if env.get("THERTIX_AUTH_EMAIL"):
        cfg["platform"]["auth_email"] = env["THERTIX_AUTH_EMAIL"]
    if env.get("THERTIX_UI_PORT"):
        try:
            cfg["agent"]["ui_port"] = int(env["THERTIX_UI_PORT"])
        except ValueError:
            pass
    if env.get("THERTIX_INGEST_URL"):
        cfg.setdefault("ingest", {})["url"] = env["THERTIX_INGEST_URL"]
    if env.get("THERTIX_INGEST_ENABLED") is not None:
        cfg.setdefault("ingest", {})["enabled"] = env["THERTIX_INGEST_ENABLED"].strip().lower() not in ("0", "false", "no")
    if env.get("THERTIX_USB_ENABLED") is not None:
        cfg.setdefault("usb", {})["enabled"] = env["THERTIX_USB_ENABLED"].strip().lower() not in ("0", "false", "no")
    if env.get("THERTIX_LANG"):
        cfg["agent"]["language"] = "ar" if env["THERTIX_LANG"].lower().startswith("ar") else "en"
    return cfg


def load(path: Optional[str] = None) -> Dict[str, Any]:
    global _CONFIG, _CONFIG_PATH
    with _LOCK:
        if _CONFIG is not None and path is None:
            return _CONFIG
        p = path or config_path()
        data: Dict[str, Any] = {}
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                data = {}
        cfg = _env_overrides(_deep_merge(DEFAULTS, data))
        _CONFIG = cfg
        _CONFIG_PATH = p
        return cfg


def current_path() -> str:
    return _CONFIG_PATH or config_path()


def save(cfg: Dict[str, Any], path: Optional[str] = None) -> str:
    global _CONFIG, _CONFIG_PATH
    with _LOCK:
        p = path or current_path()
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, p)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        _CONFIG = cfg
        _CONFIG_PATH = p
        return p


def public_view(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Config safe to hand to the local UI: no secrets, only what is set."""
    cfg = cfg or load()
    view = copy.deepcopy(cfg)
    platform = view.setdefault("platform", {})
    platform["publishable_key_present"] = bool(platform.get("publishable_key"))
    ingest = view.setdefault("ingest", {})
    ingest["token_present"] = bool(ingest.get("token") or os.environ.get(str(ingest.get("token_env") or ""), ""))
    # write-only: the key goes in, never comes back out to the page
    ingest["token"] = ""
    return view


def redact(value: str, token: str = "") -> str:
    """Strip the token out of any string that is about to be logged or shown."""
    if not value:
        return value
    if token and token in value:
        value = value.replace(token, "***redacted***")
    return value


def quarantine_dir(cfg: Optional[Dict[str, Any]] = None) -> str:
    cfg = cfg or load()
    q = (cfg.get("agent") or {}).get("quarantine_dir")
    if q:
        return os.path.expandvars(os.path.expanduser(q))
    return os.path.join(app_data_dir(), "quarantine")


def db_path() -> str:
    return os.path.join(app_data_dir(), "agent.db")


def log_path() -> str:
    return os.path.join(app_data_dir(), "agent.log")
