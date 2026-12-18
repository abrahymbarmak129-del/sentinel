"""Pure parsers for Windows command output.

Kept separate from the collectors so they can be tested on any platform with
recorded sample output.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional

from .models import NetConn


def _split_hostport(value: str):
    value = (value or "").strip()
    if not value or value == "*:*":
        return "", 0
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        try:
            return host, int(port)
        except ValueError:
            return host, 0
    if ":" not in value:
        return value, 0
    host, _, port = value.rpartition(":")
    try:
        return host, int(port)
    except ValueError:
        return host, 0


def parse_netstat(text: str, pid_names: Optional[Dict[int, str]] = None,
                  pid_paths: Optional[Dict[int, str]] = None) -> List[NetConn]:
    """Parse `netstat -ano` output into connection records."""
    pid_names = pid_names or {}
    pid_paths = pid_paths or {}
    out: List[NetConn] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if not parts:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        if proto == "TCP" and len(parts) >= 5:
            local, remote, state, pid_s = parts[1], parts[2], parts[3], parts[4]
        elif proto == "UDP" and len(parts) >= 4:
            local, remote, state, pid_s = parts[1], parts[2], "", parts[3]
        else:
            continue
        if not pid_s.isdigit():
            continue
        pid = int(pid_s)
        host, port = _split_hostport(remote)
        out.append(NetConn(
            pid=pid,
            proto=proto,
            local=local,
            remote_host=host,
            remote_port=port,
            state=state,
            process_name=pid_names.get(pid, ""),
            process_path=pid_paths.get(pid, ""),
        ))
    return out


def parse_cim_processes(payload: Any) -> List[Dict[str, Any]]:
    """Parse `Get-CimInstance Win32_Process | ConvertTo-Json` output.

    PowerShell emits a bare object when there is a single process, so both
    shapes are handled.
    """
    if isinstance(payload, str):
        payload = payload.strip()
        if not payload:
            return []
        try:
            payload = json.loads(payload)
        except ValueError:
            return []
    if isinstance(payload, dict):
        payload = [payload]
    rows: List[Dict[str, Any]] = []
    for item in payload or []:
        if not isinstance(item, dict):
            continue
        rows.append({
            "pid": int(item.get("ProcessId") or 0),
            "name": item.get("Name") or "",
            "cmdline": item.get("CommandLine") or "",
            "parent_pid": item.get("ParentProcessId"),
            "exe_path": item.get("ExecutablePath") or "",
            "username": item.get("User") or "",
        })
    return rows


def parse_tasklist_csv(text: str) -> List[Dict[str, Any]]:
    """Parse `tasklist /fo csv /nh` as a fallback process listing."""
    import csv
    import io

    rows: List[Dict[str, Any]] = []
    reader = csv.reader(io.StringIO(text or ""))
    for row in reader:
        if len(row) < 2:
            continue
        name, pid = row[0], row[1]
        if not str(pid).strip().isdigit():
            continue
        rows.append({"pid": int(pid), "name": name, "cmdline": "", "exe_path": ""})
    return rows
