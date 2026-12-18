"""Windows collectors (ctypes + built-in commands).

Every function here degrades gracefully: if a Windows API call fails, the
collector returns fewer records instead of raising, so one protected process
never stops the agent. On non-Windows systems the same functions read /proc,
which is what the test and simulation modes use.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from . import parsers
from .models import NetConn, ProcessInfo

IS_WINDOWS = sys.platform.startswith("win")

if IS_WINDOWS:  # pragma: no cover - Windows only
    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]


def _no_window() -> int:
    return 0x08000000 if IS_WINDOWS else 0  # CREATE_NO_WINDOW


def run(cmd: List[str], timeout: int = 20) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_no_window(),
            errors="replace",
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


# ------------------------------------------------------------------- processes

def list_processes() -> Dict[int, ProcessInfo]:
    if IS_WINDOWS:
        return _list_processes_windows()
    return _list_processes_posix()


def _list_processes_windows() -> Dict[int, ProcessInfo]:  # pragma: no cover - Windows only
    kernel32 = ctypes.windll.kernel32
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    out: Dict[int, ProcessInfo] = {}
    if snapshot in (0, -1):
        return out
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            name = entry.szExeFile or ""
            path = _process_image_path(int(pid))
            out[pid] = ProcessInfo(
                pid=pid,
                name=name,
                exe_path=path,
                parent_pid=int(entry.th32ParentProcessID),
            )
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return out


def _process_image_path(pid: int) -> str:  # pragma: no cover - Windows only
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        size = ctypes.c_ulong(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(handle)


def _list_processes_posix() -> Dict[int, ProcessInfo]:
    out: Dict[int, ProcessInfo] = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid_s in pids:
        pid = int(pid_s)
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as fh:
                raw = fh.read().split(b"\0")
            cmdline = " ".join(x.decode("utf-8", "replace") for x in raw if x)
            exe = os.readlink("/proc/%d/exe" % pid)
        except OSError:
            continue
        name = os.path.basename(exe) or (cmdline.split(" ")[0] if cmdline else "")
        out[pid] = ProcessInfo(pid=pid, name=name, exe_path=exe, cmdline=cmdline)
    return out


def command_lines(pids: Optional[List[int]] = None) -> Dict[int, str]:
    """Command lines for processes. One batched call per scan on Windows."""
    if not IS_WINDOWS:
        out: Dict[int, str] = {}
        for pid in (pids or []):
            try:
                with open("/proc/%d/cmdline" % pid, "rb") as fh:
                    out[pid] = " ".join(x.decode("utf-8", "replace") for x in fh.read().split(b"\0") if x)
            except OSError:
                continue
        return out
    ps = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,Name,CommandLine,ParentProcessId,ExecutablePath | ConvertTo-Json -Compress"
    )
    text = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=30)
    rows = parsers.parse_cim_processes(text)
    return {int(r["pid"]): r.get("cmdline", "") for r in rows if r.get("pid")}


def full_process_table() -> Dict[int, ProcessInfo]:
    """Process list with command lines merged in (used by the UI and checks)."""
    procs = list_processes()
    wanted = list(procs.keys())
    cmds = command_lines(wanted)
    for pid, cmd in cmds.items():
        if pid in procs:
            procs[pid].cmdline = cmd
    return procs


# ------------------------------------------------------------------- network

def list_connections(procs: Optional[Dict[int, ProcessInfo]] = None) -> List[NetConn]:
    procs = procs or {}
    if IS_WINDOWS:
        text = run(["netstat", "-ano"], timeout=25)
        if not text:
            return []
        names = {pid: p.name for pid, p in procs.items()}
        paths = {pid: p.exe_path for pid, p in procs.items()}
        return parsers.parse_netstat(text, names, paths)
    return _connections_posix(procs)


def _connections_posix(procs: Dict[int, ProcessInfo]) -> List[NetConn]:
    out: List[NetConn] = []
    for table, proto in (("/proc/net/tcp", "TCP"), ("/proc/net/tcp6", "TCP"), ("/proc/net/udp", "UDP")):
        try:
            with open(table, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        inodes: Dict[str, int] = {}
        for pid, proc in procs.items():
            try:
                fd_dir = "/proc/%d/fd" % pid
                for fd in os.listdir(fd_dir):
                    link = os.readlink(os.path.join(fd_dir, fd))
                    if link.startswith("socket:["):
                        inodes[link[8:-1]] = pid
            except OSError:
                continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            remote_hex, remote_port_hex = parts[2].split(":")
            state = parts[3]
            inode = parts[9]
            pid = inodes.get(inode, 0)
            host = _hex_ip(remote_hex)
            port = int(remote_port_hex, 16)
            if not host or host.startswith("0.0.0.0"):
                continue
            proc = procs.get(pid)
            out.append(NetConn(
                pid=pid,
                proto=proto,
                local=parts[1],
                remote_host=host,
                remote_port=port,
                state="ESTABLISHED" if state == "01" else ("LISTEN" if state == "0A" else state),
                process_name=proc.name if proc else "",
                process_path=proc.exe_path if proc else "",
            ))
    return out


def _hex_ip(value: str) -> str:
    try:
        if len(value) == 8:
            b = bytes.fromhex(value)
            return ".".join(str(x) for x in reversed(b))
        return ""
    except ValueError:
        return ""


# ------------------------------------------------------------------- autoruns

def list_autoruns() -> List[str]:
    entries: List[str] = []
    if IS_WINDOWS:  # pragma: no cover - Windows only
        import winreg

        targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ]
        for root, path in targets:
            try:
                with winreg.OpenKey(root, path) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                        except OSError:
                            break
                        entries.append("%s|%s|%s" % (path, name, value))
                        i += 1
            except OSError:
                continue
        return entries
    # Development fallback: read the user's XDG autostart entries.
    autostart = os.path.expanduser("~/.config/autostart")
    if os.path.isdir(autostart):
        for name in sorted(os.listdir(autostart)):
            entries.append("%s|%s" % (autostart, name))
    return entries


# ------------------------------------------------------------------- UI helpers

def is_admin() -> bool:
    if IS_WINDOWS:  # pragma: no cover - Windows only
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def message_box(title: str, text: str, icon: int = 0x30) -> None:  # pragma: no cover
    if IS_WINDOWS:
        try:
            ctypes.windll.user32.MessageBoxW(0, text, title, icon | 0x00040000)
            return
        except Exception:
            pass
    print("[WARN] %s: %s" % (title, text))


def toast(title: str, text: str) -> bool:  # pragma: no cover - Windows only
    """Native Windows 10/11 toast notification. Returns False if unavailable."""
    if not IS_WINDOWS:
        return False
    script = (
        "$ErrorActionPreference='Stop';"
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] > $null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime] > $null;"
        "$t=$env:THERTIX_TOAST_TITLE; $b=$env:THERTIX_TOAST_BODY;"
        "$xml='<toast><visual><binding template=\"ToastGeneric\"><text>'+[System.Security.SecurityElement]::Escape($t)+"
        "'</text><text>'+[System.Security.SecurityElement]::Escape($b)+'</text></binding></visual></toast>';"
        "$doc=New-Object Windows.Data.Xml.Dom.XmlDocument; $doc.LoadXml($xml);"
        "$toast=New-Object Windows.UI.Notifications.ToastNotification $doc;"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Thertix Endpoint Agent').Show($toast);"
    )
    env = dict(os.environ)
    env["THERTIX_TOAST_TITLE"] = title[:120]
    env["THERTIX_TOAST_BODY"] = text[:300]
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=15, env=env, creationflags=_no_window(),
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def startup_folder_shortcut_script(launcher: str) -> str:
    """PowerShell that puts a shortcut to the agent in the user's Startup folder."""
    return (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut("
        "[Environment]::GetFolderPath('Startup')+'\\Thertix Agent.lnk');"
        "$s.TargetPath='%s'; $s.WorkingDirectory='%s'; $s.Save()"
        % (launcher, os.path.dirname(launcher))
    )


def install_autostart(launcher: str) -> bool:
    if not IS_WINDOWS:
        return False
    script = startup_folder_shortcut_script(launcher)
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, timeout=20, creationflags=_no_window())
        return True
    except (OSError, subprocess.SubprocessError):
        return False
