"""SQLite event store, quarantine index and offline sync queue.

One connection guarded by a lock: the agent writes from several threads
(process watcher, file watcher, sync worker, UI) and SQLite is happier with
serialised access at this scale.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT DEFAULT '',
    data TEXT DEFAULT '{}',
    file_path TEXT,
    pid INTEGER,
    status TEXT DEFAULT 'new',
    synced_at REAL,
    sync_attempts INTEGER DEFAULT 0,
    sync_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_sync ON events(synced_at, id);

CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER,
    rule_id TEXT,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    sha256 TEXT,
    size INTEGER DEFAULT 0,
    created_at REAL NOT NULL,
    restored_at REAL,
    restore_path TEXT,
    UNIQUE(quarantine_path)
);

CREATE TABLE IF NOT EXISTS shadow (
    path TEXT PRIMARY KEY,
    shadow_path TEXT NOT NULL,
    size INTEGER DEFAULT 0,
    mtime REAL DEFAULT 0,
    captured_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    burst_id TEXT,
    original_path TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    size INTEGER DEFAULT 0,
    created_at REAL NOT NULL,
    restored_at REAL,
    restore_path TEXT
);
CREATE INDEX IF NOT EXISTS idx_recovery_created ON recovery(created_at DESC);

CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at REAL
);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------------ events
    def add_event(self, event: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO events (ts, rule_id, severity, subject, detail, data, file_path, pid)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (
                    float(event.get("ts") or time.time()),
                    event.get("rule_id", "unknown"),
                    event.get("severity", "info"),
                    event.get("subject", ""),
                    event.get("detail", ""),
                    json.dumps(event.get("data") or {}, ensure_ascii=False),
                    event.get("file_path"),
                    event.get("pid"),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_events(self, limit: int = 100, severity: Optional[str] = None,
                    query: Optional[str] = None, offset: int = 0) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM events"
        clauses: List[str] = []
        params: List[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if query:
            clauses.append("(subject LIKE ? OR detail LIKE ? OR rule_id LIKE ?)")
            like = "%" + query + "%"
            params.extend([like, like, like])
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        try:
            item["data"] = json.loads(item.get("data") or "{}")
        except ValueError:
            item["data"] = {}
        return item

    def event(self, event_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return self._row_to_event(row) if row else None

    def set_event_data(self, event_id: int, data: Dict[str, Any]) -> None:
        """Replace an event's data blob (used to record the action taken)."""
        with self._lock:
            self._conn.execute(
                "UPDATE events SET data = ? WHERE id = ?",
                (json.dumps(data or {}, ensure_ascii=False), event_id),
            )
            self._conn.commit()

    def set_status(self, event_id: int, status: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE events SET status = ? WHERE id = ?", (status, event_id))
            self._conn.commit()

    def counts(self) -> Dict[str, Any]:
        now = time.time()
        day_ago = now - 86400
        with self._lock:
            by_sev = {
                r["severity"]: r["n"]
                for r in self._conn.execute(
                    "SELECT severity, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY severity", (day_ago,)
                ).fetchall()
            }
            total = self._conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
            unsynced = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE synced_at IS NULL"
            ).fetchone()["n"]
            q_active = self._conn.execute(
                "SELECT COUNT(*) AS n FROM quarantine WHERE restored_at IS NULL"
            ).fetchone()["n"]
            last = self._conn.execute("SELECT MAX(ts) AS t FROM events").fetchone()["t"]
        return {
            "by_severity_24h": by_sev,
            "total": total,
            "unsynced": unsynced,
            "quarantined_active": q_active,
            "last_event_ts": last,
        }

    # -------------------------------------------------------------- sync queue
    def pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE synced_at IS NULL ORDER BY id ASC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def mark_synced(self, ids: Iterable[int]) -> None:
        ids = list(ids)
        if not ids:
            return
        with self._lock:
            self._conn.executemany(
                "UPDATE events SET synced_at = ?, sync_error = NULL WHERE id = ?",
                [(time.time(), i) for i in ids],
            )
            self._conn.commit()

    def mark_sync_error(self, ids: Iterable[int], message: str) -> None:
        ids = list(ids)
        if not ids:
            return
        with self._lock:
            self._conn.executemany(
                "UPDATE events SET sync_attempts = sync_attempts + 1, sync_error = ? WHERE id = ?",
                [(message[:500], i) for i in ids],
            )
            self._conn.commit()

    # --------------------------------------------------------------- quarantine
    def add_quarantine(self, record: Dict[str, Any]) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO quarantine (event_id, rule_id, original_path, quarantine_path,"
                " sha256, size, created_at) VALUES (?,?,?,?,?,?,?)",
                (
                    record.get("event_id"),
                    record.get("rule_id"),
                    record["original_path"],
                    record["quarantine_path"],
                    record.get("sha256", ""),
                    int(record.get("size") or 0),
                    float(record.get("created_at") or time.time()),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_quarantine(self, include_restored: bool = True) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM quarantine"
        if not include_restored:
            sql += " WHERE restored_at IS NULL"
        sql += " ORDER BY created_at DESC"
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [dict(r) for r in rows]

    def quarantine_item(self, qid: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM quarantine WHERE id = ?", (qid,)).fetchone()
        return dict(row) if row else None

    def mark_restored(self, qid: int, restore_path: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE quarantine SET restored_at = ?, restore_path = ? WHERE id = ?",
                (time.time(), restore_path, qid),
            )
            self._conn.commit()

    # ------------------------------------------------------ ransomware guard
    def shadow_get(self, path: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM shadow WHERE path = ?", (path,)).fetchone()
        return dict(row) if row else None

    def shadow_put(self, path: str, shadow_path: str, size: int, mtime: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO shadow (path, shadow_path, size, mtime, captured_at) VALUES (?,?,?,?,?)"
                " ON CONFLICT(path) DO UPDATE SET shadow_path = excluded.shadow_path,"
                " size = excluded.size, mtime = excluded.mtime, captured_at = excluded.captured_at",
                (path, shadow_path, int(size), float(mtime), time.time()),
            )
            self._conn.commit()

    def shadow_delete(self, path: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM shadow WHERE path = ?", (path,))
            self._conn.commit()

    def shadow_count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) AS n FROM shadow").fetchone()["n"])

    def shadow_bytes(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COALESCE(SUM(size), 0) AS n FROM shadow").fetchone()["n"])

    def recovery_add(self, burst_id: str, original_path: str, stored_path: str, size: int) -> Dict[str, Any]:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO recovery (burst_id, original_path, stored_path, size, created_at)"
                " VALUES (?,?,?,?,?)",
                (burst_id, original_path, stored_path, int(size), time.time()),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM recovery WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row) if row else {}

    def recovery_list(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM recovery ORDER BY created_at DESC, id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]

    def recovery_items(self, ids: Iterable[int]) -> List[Dict[str, Any]]:
        ids = [int(i) for i in ids]
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM recovery WHERE id IN (%s)" % marks, ids
            ).fetchall()
        return [dict(r) for r in rows]

    def recovery_mark_restored(self, recovery_id: int, restore_path: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE recovery SET restored_at = ?, restore_path = ? WHERE id = ?",
                (time.time(), restore_path, int(recovery_id)),
            )
            self._conn.commit()

    def recovery_pending(self) -> int:
        with self._lock:
            return int(self._conn.execute(
                "SELECT COUNT(*) AS n FROM recovery WHERE restored_at IS NULL"
            ).fetchone()["n"])

    # --------------------------------------------------------------------- kv
    def kv_get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except ValueError:
            return default

    def kv_set(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv (key, value, updated_at) VALUES (?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
