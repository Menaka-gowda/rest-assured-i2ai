"""Bounded defense behavior against controlled local HTTP fixtures."""

from http.server import HTTPServer
import json
import threading
import unittest
from unittest.mock import patch

from defense.checks import check_login_throttling
from mockbank.server import FAILED_LOGINS, MockBankHandler
from recon.base import validate_result


class TestDefense(unittest.TestCase):
    def setUp(self):
        # Each test starts with a fresh rate-limit window and restores other
        # fixtures' state afterward. The live server runs in a separate process.
        state = patch.dict(FAILED_LOGINS, {}, clear=True)
        state.start()
        self.addCleanup(state.stop)

    def fixture(self, limit=MockBankHandler.login_failure_limit, health_code=None, login_code=None, redirect=None):
        class Handler(MockBankHandler):
            login_failure_limit = limit

            def do_GET(self):
                self.server.get_count += 1
                if health_code is not None:
                    headers = {"Location": redirect} if redirect else None
                    self._set_headers(health_code, "application/json", headers)
                    self.wfile.write(json.dumps({"service": "other-app"}).encode())
                else:
                    super().do_GET()

            def do_POST(self):
                self.server.post_count += 1
                if login_code is not None:
                    self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    headers = {"Location": redirect} if redirect else None
                    self._set_headers(login_code, "application/json", headers)
                    self.wfile.write(b"{}")
                else:
                    super().do_POST()

        server = HTTPServer(("127.0.0.1", 0), Handler)
        server.get_count = 0
        server.post_count = 0
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()

        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        self.addCleanup(close)
        return server, f"http://127.0.0.1:{server.server_port}"

    def test_nonlocal_targets_never_open_network(self):
        with patch("defense.checks.urllib.request.build_opener") as opener:
            for target in ("http://example.com", "http://localhost.evil.com", "http://user@127.0.0.1"):
                result = check_login_throttling(target)
                validate_result(result)
                self.assertEqual(result["status"], "error")
            opener.assert_not_called()

    def test_invalid_port_never_opens_network(self):
        with patch("defense.checks.urllib.request.build_opener") as opener:
            result = check_login_throttling("http://127.0.0.1:99999")
            self.assertEqual(result["status"], "error")
            opener.assert_not_called()

    def test_slow_throttle_fixture_stops_at_three_and_reports_limited_evidence(self):
        # A server that only throttles after 5 failures is beyond the 3-attempt cap.
        server, target = self.fixture(limit=5)
        result = check_login_throttling(target)
        validate_result(result)
        self.assertEqual(result["status"], "warn")
        self.assertEqual(server.post_count, 3)
        self.assertEqual(result["raw_output"]["response_codes"], [401, 401, 401])
        self.assertFalse(result["raw_output"]["throttling_observed"])
        self.assertIn("does not establish", result["evidence"])

    def test_default_fixture_demonstrates_throttle_on_third_attempt(self):
        self.assertEqual(MockBankHandler.login_failure_limit, 2)
        server, target = self.fixture()
        result = check_login_throttling(target)
        validate_result(result)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(server.post_count, 3)
        self.assertEqual(result["raw_output"]["response_codes"], [401, 401, 429])

    def test_already_throttled_fixture_stops_after_one_attempt(self):
        server, target = self.fixture(limit=0)
        result = check_login_throttling(target)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(server.post_count, 1)
        self.assertEqual(result["raw_output"]["attempts_sent"], 1)
        self.assertIn("threshold was not established", result["evidence"])

    def test_other_local_service_gets_no_login_attempts(self):
        server, target = self.fixture(health_code=200)
        result = check_login_throttling(target)
        self.assertEqual(result["status"], "error")
        self.assertEqual(server.post_count, 0)
        self.assertEqual(result["raw_output"]["attempts_sent"], 0)

    def test_health_redirect_is_not_followed(self):
        destination, redirect = self.fixture()
        server, target = self.fixture(health_code=302, redirect=redirect + "/health")
        result = check_login_throttling(target)
        self.assertEqual(result["status"], "error")
        self.assertEqual(server.post_count, 0)
        self.assertEqual(destination.get_count, 0)
        self.assertEqual(destination.post_count, 0)

    def test_login_redirect_is_not_followed_or_retried(self):
        destination, redirect = self.fixture()
        server, target = self.fixture(login_code=307, redirect=redirect + "/login")
        result = check_login_throttling(target)
        self.assertEqual(result["status"], "error")
        self.assertEqual(server.post_count, 1)
        self.assertEqual(destination.get_count, 0)
        self.assertEqual(destination.post_count, 0)

    def test_unexpected_login_response_stops_early(self):
        for code in (200, 403, 500):
            with self.subTest(code=code):
                server, target = self.fixture(login_code=code)
                result = check_login_throttling(target)
                self.assertEqual(result["status"], "error")
                self.assertEqual(server.post_count, 1)

    def test_network_failure_is_not_retried(self):
        with patch("defense.checks.urllib.request.build_opener") as build:
            opener = build.return_value
            health = opener.open.return_value.__enter__.return_value
            health.read.return_value = b'{"status":"healthy","service":"mockbank-treasury-core"}'
            opener.open.side_effect = [opener.open.return_value, TimeoutError("Timed out")]
            result = check_login_throttling("http://127.0.0.1:8000")
        validate_result(result)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["raw_output"]["attempts_sent"], 1)
        self.assertEqual(opener.open.call_count, 2)  # One health request, one POST.


if __name__ == "__main__":
    unittest.main()
