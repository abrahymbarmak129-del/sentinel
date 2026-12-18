"""Quarantine: move, rename, record, restore.

Guarantees:
  * nothing is ever deleted - the agent has no delete code path at all;
  * a quarantined file keeps its bytes under a neutral name plus a sidecar
    record with the original path, so restore is one click;
  * restore refuses to overwrite an existing file and falls back to a
    ".restored" suffix.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from typing import Any, Dict, Optional

from .store import Store


def sha256_of(path: str, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


class Quarantine:
    def __init__(self, directory: str, store: Store):
        self.directory = os.path.abspath(directory)
        self.store = store
        os.makedirs(self.directory, exist_ok=True)

    def _target_path(self, original: str) -> str:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = os.path.basename(original) or "file"
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in base)
        return os.path.join(self.directory, "%s_%s.quarantined" % (stamp, safe))

    def quarantine_file(self, path: str, rule_id: str = "", event_id: Optional[int] = None,
                        reason: str = "") -> Dict[str, Any]:
        path = os.path.abspath(path)
        if not os.path.isfile(path):
            raise FileNotFoundError(path)
        digest = sha256_of(path)
        size = os.path.getsize(path)
        target = self._target_path(path)
        os.makedirs(self.directory, exist_ok=True)
        shutil.move(path, target)
        try:
            os.chmod(target, 0o400)
        except OSError:
            pass
        record = {
            "original_path": path,
            "quarantine_path": target,
            "sha256": digest,
            "size": size,
            "rule_id": rule_id,
            "event_id": event_id,
            "created_at": time.time(),
            "reason": reason,
        }
        qid = self.store.add_quarantine(record)
        record["id"] = qid
        sidecar = {
            "id": qid,
            "original_path": path,
            "quarantined_at": record["created_at"],
            "sha256": digest,
            "size": size,
            "rule_id": rule_id,
            "reason": reason,
            "restore_hint": "Thertix agent: Quarantine tab -> Restore",
        }
        with open(target + ".json", "w", encoding="utf-8") as fh:
            json.dump(sidecar, fh, indent=2, ensure_ascii=False)
        return record

    def restore(self, qid: int) -> Dict[str, Any]:
        item = self.store.quarantine_item(qid)
        if not item:
            raise KeyError("quarantine item %s not found" % qid)
        if item.get("restored_at"):
            raise ValueError("already restored")
        qpath = item["quarantine_path"]
        if not os.path.exists(qpath):
            raise FileNotFoundError(qpath)
        target = item["original_path"]
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        if os.path.exists(target):
            stem, ext = os.path.splitext(target)
            target = "%s.restored%s" % (stem, ext)
        shutil.move(qpath, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        sidecar = qpath + ".json"
        if os.path.exists(sidecar):
            os.replace(sidecar, target + ".thertix-restored.json")
        self.store.mark_restored(qid, target)
        return {"id": qid, "restored_to": target}

    def list(self, include_restored: bool = True) -> list:
        items = self.store.list_quarantine(include_restored=include_restored)
        for item in items:
            item["exists"] = os.path.exists(item["quarantine_path"])
        return items
