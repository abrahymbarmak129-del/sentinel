"""The dashboard reporter, tested against the ingest function's real contract.

The field sets and enum values below are copied from
supabase/functions/ingest/index.ts: the function rejects any unknown field with
400 and any value outside an enum with 400, so a payload that passes these
assertions is a payload the function will accept. That is the whole point of
this test - a client that "reports to the dashboard" but sends a field the
function rejects would look fine locally and write nothing.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from thertix_agent.report import Reporter  # noqa: E402
from thertix_agent.store import Store  # noqa: E402

# --- the contract, from supabase/functions/ingest/index.ts -------------------
WAF_EVENT_FIELDS = {"request_method", "request_path", "source_ip", "matched_rule_id",
                    "rule_name", "action_taken", "payload_sample", "severity"}
SECURITY_EVENT_FIELDS = {"asset_id", "source", "attack_category", "severity", "status",
                         "source_ip", "target_resource", "description", "raw_payload",
                         "detected_at"}
WAF_ACTIONS = {"blocked", "monitored", "logged"}
SEVERITIES = {"low", "medium", "high", "critical"}
ATTACK_CATEGORIES = {"brute_force", "sql_injection", "ddos", "port_scanning",
                     "suspicious_login", "unauthorized_access", "other"}


class FakeIngest:
    """A stand-in for the edge function: records calls, answers on demand."""

    def __init__(self) -> None:
        self.requests = []
        self.routes = []          # per-call status to return, in order
        self.default = (201, {"success": True})
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8") if length else ""
                route = self.path.rsplit("/", 1)[-1]
                outer.requests.append({
                    "route": route,
                    "auth": self.headers.get("Authorization", ""),
                    "body": json.loads(body or "{}"),
                })
                status, payload = outer.routes.pop(0) if outer.routes else outer.default
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/functions/v1/ingest" % self.port

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class ReporterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="sentinel-report-")
        self.store = Store(os.path.join(self.tmp, "agent.db"))
        self.ingest = FakeIngest()
        self.ingest.start()
        self.cfg = {
            "ingest": {"enabled": True, "url": self.ingest.url, "token": "test-key",
                       "token_env": "SENTINEL_TEST_NO_SUCH_ENV", "device_name": "lab-pc",
                       "interval_seconds": 15, "batch_size": 20},
            "platform": {"base_url": ""},
        }
        self.reporter = Reporter(self.cfg, self.store)

    def tearDown(self) -> None:
        self.ingest.stop()
        self.store.close()

    def add_event(self, **kwargs):
        event = {
            "ts": 1766000000.0, "rule_id": "client_file_threat", "severity": "critical",
            "subject": "evil.ps1", "detail": "/media/E/evil.ps1: client_ps_download_cradle",
            "data": {"verdict": "malicious", "score": 50, "sha256": "abc", "device": "E:\\",
                     "action": "blocked",
                     "scan": {"findings": [{"id": "client_ps_download_cradle", "layer": "content"}],
                              "layers": ["hash", "content"]}},
            "file_path": "/media/E/evil.ps1", "pid": None,
        }
        event.update(kwargs)
        event_id = self.store.add_event(event)
        event["id"] = event_id
        return event

    # ------------------------------------------------------------- payloads
    def test_waf_payload_matches_the_ingest_contract(self) -> None:
        event = self.add_event()
        payload = self.reporter.waf_payload(event)
        self.assertTrue(set(payload) <= WAF_EVENT_FIELDS)
        self.assertEqual(set(payload), WAF_EVENT_FIELDS - {"source_ip", "matched_rule_id"})
        self.assertIn(payload["action_taken"], WAF_ACTIONS)
        self.assertIn(payload["severity"], SEVERITIES)
        self.assertEqual(payload["request_method"], "USB")  # data has a device
        self.assertTrue(payload["rule_name"].startswith("CLIENT/"))
        self.assertIsInstance(payload["payload_sample"], str)
        self.assertLessEqual(len(payload["request_path"]), 400)

    def test_security_payload_matches_the_ingest_contract(self) -> None:
        event = self.add_event()
        payload = self.reporter.security_payload(event)
        self.assertTrue(set(payload) <= SECURITY_EVENT_FIELDS)
        self.assertIn(payload["attack_category"], ATTACK_CATEGORIES)
        self.assertIn(payload["severity"], SEVERITIES)
        self.assertEqual(payload["source"], "thertix_client")
        self.assertRegex(payload["detected_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertIsInstance(payload["raw_payload"], dict)

    def test_method_and_action_follow_the_rule(self) -> None:
        proc = self.add_event(rule_id="proc_masquerade", severity="critical", file_path=None,
                              data={"action": "monitored", "title_en": "System process name from the wrong location"})
        payload = self.reporter.waf_payload(proc)
        self.assertEqual(payload["request_method"], "PROC")
        self.assertEqual(payload["action_taken"], "monitored")

    # ---------------------------------------------------------------- sending
    def test_flush_reports_and_marks_synced(self) -> None:
        self.add_event()
        result = self.reporter.flush()
        self.assertTrue(result["ok"])
        routes = [r["route"] for r in self.ingest.requests]
        self.assertEqual(routes, ["waf-event", "security-event"])  # critical -> both
        self.assertEqual(self.ingest.requests[0]["auth"], "Bearer test-key")
        self.assertEqual(self.store.counts()["unsynced"], 0)

    def test_low_severity_only_posts_the_waf_event(self) -> None:
        self.add_event(severity="low", data={"action": "monitored"})
        self.reporter.flush()
        self.assertEqual([r["route"] for r in self.ingest.requests], ["waf-event"])

    def test_rejected_key_keeps_the_event_queued(self) -> None:
        self.add_event()
        self.ingest.default = (401, {"error": "Invalid or expired access token."})
        result = self.reporter.flush()
        self.assertFalse(result["ok"])
        self.assertIn("401", result["message"])
        self.assertEqual(self.store.counts()["unsynced"], 1)

    def test_malformed_row_is_dropped_not_retried_forever(self) -> None:
        self.add_event()
        self.ingest.default = (400, {"error": "Unknown field: nope"})
        result = self.reporter.flush()
        self.assertFalse(result["ok"])
        self.assertEqual(self.store.counts()["unsynced"], 0)
        row = self.store.list_events(1)[0]
        self.assertIn("rejected", row["sync_error"] or "")

    def test_nothing_to_do_when_queue_is_empty(self) -> None:
        result = self.reporter.flush()
        self.assertTrue(result["ok"])
        self.assertIn("nothing", result["message"])
        self.assertEqual(self.ingest.requests, [])

    # ------------------------------------------------------------ diagnostics
    def test_connection_probe_proves_the_key_without_writing(self) -> None:
        self.ingest.default = (400, {"error": "Unknown field: __sentinel_probe__"})
        result = self.reporter.test_connection()
        self.assertTrue(result["ok"])
        self.assertIn("nothing was written", result["message"])
        self.assertEqual(self.ingest.requests[0]["body"], {"__sentinel_probe__": True})

    def test_connection_reports_a_bad_key(self) -> None:
        self.ingest.default = (401, {"error": "Invalid or expired access token."})
        result = self.reporter.test_connection()
        self.assertFalse(result["ok"])
        self.assertIn("401", result["message"])

    def test_reporter_is_off_without_a_key(self) -> None:
        cfg = {"ingest": {"enabled": True, "url": self.ingest.url, "token": "",
                          "token_env": "SENTINEL_TEST_NO_SUCH_ENV"}, "platform": {}}
        reporter = Reporter(cfg, self.store)
        self.assertFalse(reporter.enabled)
        self.add_event()
        result = reporter.flush()
        self.assertFalse(result["ok"])
        self.assertIn("off", result["message"])
        self.assertEqual(self.store.counts()["unsynced"], 1)

    def test_url_falls_back_to_the_project_base(self) -> None:
        cfg = {"ingest": {"enabled": True, "url": "", "token": "k"},
               "platform": {"base_url": "https://example.supabase.co"}}
        reporter = Reporter(cfg, self.store)
        self.assertEqual(reporter.url(), "https://example.supabase.co/functions/v1/ingest")

    def test_key_can_come_from_the_environment(self) -> None:
        os.environ["SENTINEL_TEST_INGEST_KEY"] = "from-env"
        try:
            cfg = {"ingest": {"enabled": True, "url": self.ingest.url, "token": "",
                              "token_env": "SENTINEL_TEST_INGEST_KEY"}, "platform": {}}
            reporter = Reporter(cfg, self.store)
            self.assertTrue(reporter.enabled)
            self.assertEqual(reporter.token(), "from-env")
        finally:
            os.environ.pop("SENTINEL_TEST_INGEST_KEY", None)


if __name__ == "__main__":
    unittest.main()
