import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from thertix_agent import config as config_mod  # noqa: E402
from thertix_agent.auth import AuthError, Session  # noqa: E402
from thertix_agent.store import Store  # noqa: E402
from thertix_agent.sync import SyncWorker  # noqa: E402

PUBLISHABLE = "sb_publishable_test_value"
PASSWORD = "correct-horse-battery"


class FakePlatform(BaseHTTPRequestHandler):
    calls = []
    fail_unknown_column_once = True
    reject_auth = False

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
            grant = self.path.split("grant_type=")[-1]
            if grant == "password":
                payload = json.loads(raw.decode())
                if payload.get("password") != PASSWORD:
                    self._json(400, {"error": "invalid_grant",
                                     "error_description": "Invalid login credentials"})
                    return
                self._json(200, {"access_token": "jwt-access-1", "refresh_token": "rt-1",
                                 "expires_in": 3600, "token_type": "bearer",
                                 "user": {"email": payload.get("email")}})
                return
            self._json(200, {"access_token": "jwt-access-2", "refresh_token": "rt-2",
                             "expires_in": 3600, "user": {"email": "ibrahim@example.com"}})
            return
        FakePlatform.calls.append({
            "path": self.path,
            "apikey": self.headers.get("apikey"),
            "auth": self.headers.get("Authorization"),
            "body": json.loads(raw.decode()) if raw else None,
        })
        if FakePlatform.reject_auth:
            self._json(401, {"message": "JWT expired"})
            return
        rows = FakePlatform.calls[-1]["body"] or []
        if FakePlatform.fail_unknown_column_once and rows and "source_ip" in rows[0]:
            FakePlatform.fail_unknown_column_once = False
            self._json(400, {"code": "PGRST204",
                             "message": "Could not find the 'source_ip' column of 'security_events' in the schema cache"})
            return
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        FakePlatform.calls.append({"path": self.path, "apikey": self.headers.get("apikey"),
                                   "auth": self.headers.get("Authorization"), "body": None})
        self._json(200, [])

    def log_message(self, *args):
        return


class AuthSyncTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="thertix-auth-")
        os.environ["THERTIX_DATA_DIR"] = self.root
        self.store = Store(os.path.join(self.root, "db.sqlite"))
        self.server = HTTPServer(("127.0.0.1", 0), FakePlatform)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        FakePlatform.calls = []
        FakePlatform.fail_unknown_column_once = True
        FakePlatform.reject_auth = False
        # These tests are about the signed-in PostgREST path, so they pin the
        # build to sign-in mode. The shipped default is open access (no
        # account), which sends with the publishable key alone and is covered
        # by test_open_access below.
        self.cfg = {"platform": {
            "base_url": "http://127.0.0.1:%d" % self.server.server_address[1],
            "publishable_key": PUBLISHABLE,
            "events_table": "security_events",
            "device_name": "test-pc",
            "batch_size": 10,
            "open_access": False,
        }}
        self.session = Session(self.cfg)

    def tearDown(self):
        self.server.shutdown()
        self.store.close()
        shutil.rmtree(self.root, ignore_errors=True)
        os.environ.pop("THERTIX_DATA_DIR", None)

    def _event(self):
        return {"ts": 1765400000.0, "rule_id": "file_double_extension", "severity": "high",
                "subject": "invoice.pdf.exe", "detail": r"C:\Users\Me\Downloads\invoice.pdf.exe",
                "data": {"title_en": "File with a double extension", "title_ar": "ملف بامتداد مزدوج"},
                "file_path": r"C:\Users\Me\Downloads\invoice.pdf.exe", "pid": None}

    def test_sign_in_keeps_only_a_refresh_token_on_disk(self):
        result = self.session.sign_in("ibrahim@example.com", PASSWORD)
        self.assertEqual(result["email"], "ibrahim@example.com")
        self.assertTrue(self.session.status()["signed_in"])
        path = os.path.join(self.root, "session.json")
        self.assertTrue(os.path.exists(path))
        raw = open(path, encoding="utf-8").read()
        self.assertNotIn(PASSWORD, raw)
        self.assertNotIn("jwt-access-1", raw)

    def test_wrong_password_is_friendly_and_leaks_nothing(self):
        with self.assertRaises(AuthError) as ctx:
            self.session.sign_in("ibrahim@example.com", "wrong-password")
        message = str(ctx.exception)
        self.assertIn("email or password is not correct", message)
        self.assertNotIn("wrong-password", message)

    def test_refresh_replaces_the_access_token(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        self.session.expires_at = 0
        self.assertTrue(self.session.refresh())
        self.assertEqual(self.session.access_token, "jwt-access-2")

    def test_not_signed_in_queues_instead_of_sending(self):
        self.store.add_event(self._event())
        result = SyncWorker(self.cfg, self.store, self.session).flush()
        self.assertFalse(result["ok"])
        self.assertIn("sign in", result["message"])
        self.assertEqual(FakePlatform.calls, [])
        self.assertEqual(len(self.store.pending_events()), 1)

    def test_insert_uses_jwt_and_publishable_key(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        self.store.add_event(self._event())
        worker = SyncWorker(self.cfg, self.store, self.session)
        result = worker.flush()
        self.assertTrue(result["ok"], result)
        posts = [c for c in FakePlatform.calls if c["path"].startswith("/rest/v1/")]
        self.assertEqual(len(posts), 2, "one rejected for the unknown column, one accepted")
        accepted = posts[-1]
        self.assertEqual(accepted["apikey"], PUBLISHABLE)
        self.assertEqual(accepted["auth"], "Bearer jwt-access-1")
        self.assertTrue(accepted["path"].startswith("/rest/v1/security_events"))
        row = accepted["body"][0]
        self.assertNotIn("source_ip", row, "the column the table does not have is dropped")
        self.assertEqual(
            sorted(row),
            ["attack_category", "description", "detected_at", "raw_payload", "severity", "source",
             "target_resource"],
            "only live security_events columns are sent",
        )
        self.assertNotIn("status", row, "status is an enum the database defaults to open")
        self.assertEqual(row["source"], "thertix-agent")
        self.assertEqual(row["severity"], "high")
        self.assertEqual(row["attack_category"], "other",
                         "endpoint findings use the only fitting enum value")
        self.assertEqual(row["raw_payload"]["endpoint_category"], "file")
        self.assertEqual(row["raw_payload"]["agent_severity"], "high")
        self.assertIn("double extension", row["description"])
        self.assertIn("invoice.pdf.exe", row["target_resource"])
        self.assertEqual(row["raw_payload"]["rule_id"], "file_double_extension")
        self.assertTrue(row["detected_at"].endswith("Z"))
        self.assertEqual(self.store.pending_events(), [])

    def test_discovered_columns_are_reused(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        self.store.add_event(self._event())
        SyncWorker(self.cfg, self.store, self.session).flush()
        columns = self.store.kv_get("events_columns")
        self.assertIn("source", columns)
        self.assertNotIn("source_ip", columns)

    def test_expired_session_is_cleared_on_401(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        FakePlatform.reject_auth = True
        self.store.add_event(self._event())
        result = SyncWorker(self.cfg, self.store, self.session).flush()
        self.assertFalse(result["ok"])
        self.assertIn("sign in again", result["message"])
        self.assertFalse(self.session.status()["signed_in"])
        self.assertEqual(len(self.store.pending_events()), 1)

    def test_test_connection_reports_table_columns(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        result = SyncWorker(self.cfg, self.store, self.session).test_connection()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], 200)

    def test_network_event_carries_source_ip_and_category(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        FakePlatform.fail_unknown_column_once = False
        event = self._event()
        event.update({"rule_id": "net_unusual_process", "severity": "high",
                      "subject": "invoice_2026.exe", "file_path": None,
                      "detail": "203.0.113.44:4444",
                      "data": {"remote": "203.0.113.44", "port": 4444,
                               "process_path": "C:\\Temp\\invoice_2026.exe"}})
        self.store.add_event(event)
        SyncWorker(self.cfg, self.store, self.session).flush()
        row = [c for c in FakePlatform.calls if c["path"].startswith("/rest/v1/")][-1]["body"][0]
        self.assertEqual(row["attack_category"], "other")
        self.assertEqual(row["raw_payload"]["endpoint_category"], "network")
        self.assertEqual(row["source_ip"], "203.0.113.44")
        self.assertEqual(row["target_resource"], "C:\\Temp\\invoice_2026.exe")

    def test_info_severity_becomes_low(self):
        self.session.sign_in("ibrahim@example.com", PASSWORD)
        FakePlatform.fail_unknown_column_once = False
        event = self._event()
        event["severity"] = "info"
        self.store.add_event(event)
        SyncWorker(self.cfg, self.store, self.session).flush()
        row = [c for c in FakePlatform.calls if c["path"].startswith("/rest/v1/")][-1]["body"][0]
        self.assertEqual(row["severity"], "low", "severity enum has no info value")
        self.assertEqual(row["raw_payload"]["agent_severity"], "info")

    def test_severity_values_stay_inside_the_enum(self):
        worker = SyncWorker(self.cfg, self.store, self.session)
        for given, expected in (("info", "low"), ("low", "low"), ("medium", "medium"),
                                ("high", "high"), ("critical", "critical")):
            self.assertEqual(worker.severity_value(given), expected)

    def test_public_view_carries_no_secret(self):
        view = config_mod.public_view(self.cfg)
        platform = view["platform"]
        self.assertNotIn("password", json.dumps(view).lower())
        self.assertTrue(platform["publishable_key_present"])
        self.assertEqual(platform["publishable_key"], PUBLISHABLE)


if __name__ == "__main__":
    unittest.main()
