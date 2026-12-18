#!/usr/bin/env python3
"""End to end check of the sign-in build, without Windows and without the real platform.

Starts a fake Supabase (auth + PostgREST), signs in, seeds the demo detections,
waits for the insert, then restores a quarantined file through the real HTTP API.

    python tools/verify_e2e.py
"""
import json
import os
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

EMAIL = "ibrahim@example.com"
PASSWORD = "demo-password"
PUBLISHABLE = "sb_publishable_demo"
received = {"auth": [], "inserts": [], "reads": []}


class FakeSupabase(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if self.path.startswith("/auth/v1/token"):
            received["auth"].append({"apikey": self.headers.get("apikey"), "path": self.path})
            payload = json.loads(raw.decode() or "{}")
            if payload.get("password") != PASSWORD:
                self._json(400, {"error": "invalid_grant", "error_description": "Invalid login credentials"})
                return
            self._json(200, {"access_token": "jwt-demo-access", "refresh_token": "rt-demo",
                             "expires_in": 3600, "user": {"email": payload.get("email")}})
            return
        received["inserts"].append({
            "path": self.path,
            "apikey": self.headers.get("apikey"),
            "authorization": self.headers.get("Authorization"),
            "rows": json.loads(raw.decode() or "[]"),
        })
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        received["reads"].append({"path": self.path, "apikey": self.headers.get("apikey"),
                                  "authorization": self.headers.get("Authorization")})
        self._json(200, [])

    def log_message(self, *args):
        return


def main() -> int:
    workdir = tempfile.mkdtemp(prefix="thertix-e2e-")
    os.environ["THERTIX_DATA_DIR"] = workdir
    os.environ.pop("THERTIX_CONFIG", None)

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeSupabase)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    from thertix_agent import config as config_mod
    from thertix_agent import demo
    from thertix_agent.auth import Session
    from thertix_agent.main import build
    from thertix_agent.ui import UiServer

    cfg = config_mod.load()
    cfg["platform"].update({
        "base_url": "http://127.0.0.1:%d" % port,
        "publishable_key": PUBLISHABLE,
        "events_table": "security_events",
        "device_name": "e2e-pc",
        "sync_interval_seconds": 2,
    })
    cfg["agent"]["scan_interval_seconds"] = 5
    cfg["agent"]["file_scan_interval_seconds"] = 5
    config_mod.save(cfg)

    store, quarantine, notifier, reputation, sync, session, agent = build(cfg)
    agent.start()
    ui = UiServer(agent, store, quarantine, sync, reputation, cfg, session=session, port=0)
    url = ui.start()

    def post(path, payload):
        req = urllib.request.Request(
            url.rstrip("/") + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "X-Thertix-Token": ui.token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())

    seeded = demo.seed(agent, cfg, os.path.join(workdir, "demo"))
    print("seeded:", seeded)

    queued = sync.flush()
    print("before sign in:", queued["message"])
    assert received["inserts"] == [], "nothing may be sent before a session exists"

    signed = post("/api/auth/signin", {"email": EMAIL, "password": PASSWORD})
    print("sign in:", signed["email"], "session expires in", signed["auth"]["expires_in"], "s")

    result = sync.flush()
    print("sync:", result["message"])
    assert result["ok"], result
    insert = received["inserts"][-1]
    assert insert["apikey"] == PUBLISHABLE, insert["apikey"]
    assert insert["authorization"] == "Bearer jwt-demo-access", insert["authorization"]
    assert insert["path"].startswith("/rest/v1/security_events"), insert["path"]
    rows = insert["rows"]
    print("rows inserted:", len(rows))
    assert len(rows) == seeded["events"], (len(rows), seeded)
    print("first row:", rows[0]["attack_category"], rows[0]["severity"], "|", rows[0]["description"][:60])
    expected = {"source", "severity", "attack_category", "source_ip",
                "target_resource", "description", "raw_payload", "detected_at"}
    for row in rows:
        assert set(row) <= expected, sorted(set(row) - expected)
    assert rows[0]["source"] == "thertix-agent"
    assert rows[0]["attack_category"] == "other"
    for row in rows:
        assert row["severity"] in ("low", "medium", "high", "critical"), row["severity"]
        assert "endpoint_category" in row["raw_payload"]
    print("queue after sync:", store.counts()["unsynced"])

    state = json.loads(urllib.request.urlopen(url.rstrip("/") + "/api/state", timeout=10).read().decode())
    print("auth in ui state:", state["auth"]["signed_in"], state["auth"]["email"])
    assert state["auth"]["signed_in"] is True
    assert PASSWORD not in json.dumps(state), "the password must never reach the UI state"

    items = quarantine.list(include_restored=False)
    assert items, "nothing was quarantined"
    restored = post("/api/quarantine/restore", {"id": items[0]["id"]})
    print("restore ->", restored["result"]["restored_to"])
    assert os.path.exists(restored["result"]["restored_to"])

    out = post("/api/auth/signout", {})
    print("sign out:", out["auth"]["signed_in"])
    assert out["auth"]["signed_in"] is False

    agent.stop()
    ui.stop()
    store.close()
    server.shutdown()
    print("\nE2E OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
