"""Plain data records passed between collectors and detectors.

These are deliberately framework-free so the detection logic can be unit
tested on any operating system.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class ProcessInfo:
    pid: int
    name: str = ""
    exe_path: str = ""
    cmdline: str = ""
    parent_pid: Optional[int] = None
    username: str = ""
    created_at: Optional[float] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "exe_path": self.exe_path,
            "parent_pid": self.parent_pid,
            "username": self.username,
        }


@dataclass
class NetConn:
    pid: int
    proto: str = "TCP"
    local: str = ""
    remote_host: str = ""
    remote_port: int = 0
    state: str = ""
    process_name: str = ""
    process_path: str = ""


@dataclass
class FileInfo:
    path: str
    name: str = ""
    ext: str = ""
    size: int = 0
    created_at: Optional[float] = None
    modified_at: Optional[float] = None
    origin: str = "unknown"  # browser | download | unknown
    sha256: str = ""
    mime: str = ""


@dataclass
class Detection:
    rule_id: str
    severity: str
    subject: str
    detail: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    ts: Optional[float] = None
    file_path: Optional[str] = None
    pid: Optional[int] = None
