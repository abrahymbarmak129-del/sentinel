"""Immediate, visible desktop warnings.

Strategy, best available first:
  1. Tkinter popup in the corner of the screen (available with a full Python
     install, non blocking, auto closes);
  2. native Windows toast (packaged runtime, no dependencies);
  3. a modal MessageBox (always available on Windows);
  4. console output (development on Linux/macOS).

Warnings are rate limited and coalesced so a burst of detections cannot lock
the desktop.
"""
from __future__ import annotations

import queue
import threading
import time
from typing import Any, Dict, List, Optional

from . import platform_win
from .rules import rule_title


class Notifier:
    def __init__(self, lang: str = "en", enabled: bool = True, min_severity: str = "medium"):
        self.lang = lang
        self.enabled = enabled
        self.min_severity = min_severity
        self._queue: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._last_shown = 0.0
        self._min_gap = 3.0
        self.shown: List[Dict[str, Any]] = []

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="notifier", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def warn(self, event: Dict[str, Any]) -> None:
        if not self.enabled:
            return
        self._queue.put(event)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                event = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            gap = time.time() - self._last_shown
            if gap < self._min_gap:
                time.sleep(self._min_gap - gap)
            pending = 0
            while True:
                try:
                    event = self._queue.get_nowait()
                    pending += 1
                except queue.Empty:
                    break
            self._show(event, pending)
            self._last_shown = time.time()

    def _show(self, event: Dict[str, Any], extra: int = 0) -> None:
        rule_id = event.get("rule_id", "")
        title = rule_title(rule_id, self.lang)
        sev = str(event.get("severity", "")).upper()
        subject = event.get("subject", "")
        detail = event.get("detail", "")
        head = "Thertix: %s" % sev
        body = "%s\n%s" % (title, subject)
        if detail and detail != subject:
            body += "\n" + detail
        if extra:
            body += "\n(+%d more)" % extra
        self.shown.append({"ts": time.time(), "rule_id": rule_id, "title": title})
        if len(self.shown) > 200:
            self.shown = self.shown[-200:]
        if self._tk_popup(head, body):
            return
        if platform_win.toast(head, body):
            return
        if platform_win.IS_WINDOWS:
            platform_win.message_box(head, body, icon=0x30)
            return
        print("[WARN] %s | %s" % (head, body.replace("\n", " | ")))

    def _tk_popup(self, head: str, body: str) -> bool:  # pragma: no cover - needs a display
        try:
            import tkinter as tk
        except Exception:
            return False
        try:
            root = tk.Tk()
        except Exception:
            return False
        try:
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            try:
                root.attributes("-alpha", 0.96)
            except Exception:
                pass
            root.configure(bg="#0b1220")
            width, height = 420, 130
            screen_w = root.winfo_screenwidth()
            screen_h = root.winfo_screenheight()
            root.geometry("%dx%d+%d+%d" % (width, height, screen_w - width - 24, screen_h - height - 64))
            frame = tk.Frame(root, bg="#0b1220", highlightbackground="#ef4444", highlightthickness=2)
            frame.pack(fill="both", expand=True)
            tk.Label(frame, text=head, fg="#f87171", bg="#0b1220",
                     font=("Segoe UI", 11, "bold"), anchor="w").pack(fill="x", padx=12, pady=(10, 0))
            tk.Label(frame, text=body, fg="#e5e7eb", bg="#0b1220", justify="left",
                     wraplength=390, font=("Segoe UI", 9), anchor="w").pack(fill="both", expand=True, padx=12, pady=(2, 8))
            root.after(12000, root.destroy)
            root.mainloop()
            return True
        except Exception:
            try:
                root.destroy()
            except Exception:
                pass
            return False
