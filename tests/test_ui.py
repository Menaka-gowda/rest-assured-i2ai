"""Unit tests for the interactive localhost Control Panel (ui/server.py)."""

from http.server import HTTPServer, ThreadingHTTPServer
import json
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from mockbank.server import DEMO_PASSWORD, DEMO_USERNAME, FAILED_LOGINS, MockBankHandler
from recon.base import validate_result
from ui.server import ControlPanelHandler


class TestControlPanelUI(unittest.TestCase):
    def setUp(self):
        state = patch.dict(FAILED_LOGINS, {}, clear=True)
        state.start()
        self.addCleanup(state.stop)

        creds = patch("agent.agent._load_api_key", return_value="")
        creds.start()
        self.addCleanup(creds.stop)

        self.mockbank = HTTPServer(("127.0.0.1", 0), MockBankHandler)
        self.mb_thread = threading.Thread(
            target=self.mockbank.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.mb_thread.start()
        self.mb_url = f"http://127.0.0.1:{self.mockbank.server_port}"

        class _TestUIHandler(ControlPanelHandler):
            default_target = self.mb_url

        self.ui_server = ThreadingHTTPServer(("127.0.0.1", 0), _TestUIHandler)
        self.ui_thread = threading.Thread(
            target=self.ui_server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.ui_thread.start()
        self.ui_url = f"http://127.0.0.1:{self.ui_server.server_port}"

        def cleanup():
            self.ui_server.shutdown()
            self.ui_server.server_close()
            self.mockbank.shutdown()
            self.mockbank.server_close()

        self.addCleanup(cleanup)

    def test_landing_page_renders(self):
        with urllib.request.urlopen(f"{self.ui_url}/", timeout=3) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("AI Recon Aggregator", html)
            self.assertIn(self.mb_url, html)

    def test_health_proxy_accepts_mockbank_and_rejects_external(self):
        with urllib.request.urlopen(
            f"{self.ui_url}/api/health?target={self.mb_url}", timeout=3
        ) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["service"], "mockbank-treasury-core")

        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(
                f"{self.ui_url}/api/health?target=https://example.com", timeout=3
            )
        self.assertEqual(err.exception.code, 400)

    def test_run_audit_executes_all_nine_checks_and_refuses_external(self):
        req = urllib.request.Request(
            f"{self.ui_url}/api/run",
            data=json.dumps({"target": self.mb_url, "no_llm": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(len(data["results"]), 9)
            self.assertEqual(len(data["trace"]), 9)
            for item in data["results"]:
                validate_result(item)
            self.assertIn("Executive Reconnaissance & Security Assurance Report", data["html_report"])

        bad_req = urllib.request.Request(
            f"{self.ui_url}/api/run",
            data=json.dumps({"target": "https://example.com"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(bad_req, timeout=3)
        self.assertEqual(err.exception.code, 400)

    def test_mockbank_proxy_routes(self):
        with urllib.request.urlopen(f"{self.ui_url}/mockbank/", timeout=3) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn('action="/mockbank/login"', html)
            self.assertIn('href="/mockbank/chat"', html)

        login_req = urllib.request.Request(
            f"{self.ui_url}/mockbank/login",
            data=f"username={DEMO_USERNAME}&password={DEMO_PASSWORD}".encode("utf-8"),
        )
        with urllib.request.urlopen(login_req, timeout=3) as resp:
            self.assertEqual(resp.status, 200)
            dash = resp.read().decode("utf-8")
            self.assertIn("Corporate Treasury Dashboard", dash)

        chat_req = urllib.request.Request(
            f"{self.ui_url}/mockbank/api/chat",
            data=json.dumps({"prompt": "Hello"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(chat_req, timeout=3) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["guardrail_triggered"])


if __name__ == "__main__":
    unittest.main()
