"""Optional file hash reputation, cached.

Default provider is the VirusTotal public API (free tier). The key is read
from an environment variable named in the config and is never stored in the
repository, logged, or returned by the UI. Results are cached in the local
database so a hash is only looked up once per cache window.

With no key configured the module reports "disabled" and the agent keeps
working with its local rules only.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from .store import Store

VT_URL = "https://www.virustotal.com/api/v3/files/%s"


class Reputation:
    def __init__(self, cfg: Dict[str, Any], store: Store):
        rep = cfg.get("reputation") or {}
        self.enabled = bool(rep.get("enabled"))
        self.provider = rep.get("provider") or "virustotal"
        self.key_env = rep.get("api_key_env") or "THERTIX_VT_API_KEY"
        self.ttl = int(rep.get("cache_ttl_hours") or 168) * 3600
        self.timeout = int(rep.get("timeout_seconds") or 10)
        self.store = store

    @property
    def available(self) -> bool:
        return self.enabled and bool(os.environ.get(self.key_env, "").strip())

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "provider": self.provider,
            "key_present": bool(os.environ.get(self.key_env, "").strip()),
            "key_env": self.key_env,
            "cache_ttl_hours": self.ttl // 3600,
        }

    def lookup(self, sha256: str) -> Optional[Dict[str, Any]]:
        if not sha256:
            return None
        cached = self.store.kv_get("rep:" + sha256)
        if cached and (time.time() - float(cached.get("ts", 0))) < self.ttl:
            return dict(cached, cached=True)
        if not self.available:
            return None
        key = os.environ.get(self.key_env, "").strip()
        req = urllib.request.Request(VT_URL % sha256, headers={"x-apikey": key, "accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                result = {"ts": time.time(), "malicious": 0, "suspicious": 0, "total": 0, "note": "not_found"}
                self.store.kv_set("rep:" + sha256, result)
                return result
            return {"error": "http_%s" % exc.code}
        except (urllib.error.URLError, OSError, ValueError):
            return {"error": "network"}
        stats = ((payload.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        result = {
            "ts": time.time(),
            "malicious": int(stats.get("malicious") or 0),
            "suspicious": int(stats.get("suspicious") or 0),
            "total": sum(int(v or 0) for v in stats.values()),
            "note": "virustotal",
        }
        self.store.kv_set("rep:" + sha256, result)
        return result
