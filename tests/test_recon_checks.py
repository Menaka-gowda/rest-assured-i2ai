"""Unit tests for KI-3 and KI-5 recon checks against MockBank."""

import threading
import time
import unittest
from http.server import HTTPServer
from unittest.mock import patch

from defense.checks import check_login_throttling
from mockbank.server import DEFAULT_HOST, FAILED_LOGINS, MockBankHandler
from recon.base import validate_result
from recon.checks import (
    RECON_CHECKS,
    check_ai_conversational_endpoint,
    check_anomalous_origin,
    check_caching_csrf,
    check_credential_harvesting,
    check_metadata_disclosure,
    check_security_headers,
    check_tls_configuration,
    check_username_enumeration,
)

TEST_PORT = 8993
BASE_URL = f"http://{DEFAULT_HOST}:{TEST_PORT}"


class TestReconChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer((DEFAULT_HOST, TEST_PORT), MockBankHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FAILED_LOGINS.clear()

    def test_catalog_has_all_eight_checks(self):
        self.assertEqual(
            set(RECON_CHECKS),
            {
                "security_headers",
                "metadata_disclosure",
                "caching_and_csrf",
                "username_enumeration",
                "credential_harvesting",
                "ai_conversational_endpoint",
                "anomalous_origin",
                "tls_configuration",
            },
        )
        for name, fn in RECON_CHECKS.items():
            self.assertTrue(callable(fn), name)

    def test_refuses_non_localhost_without_network(self):
        with patch("recon.checks.urllib.request.urlopen") as mock_open, patch(
            "recon.checks.urllib.request.build_opener"
        ) as mock_opener:
            for fn in RECON_CHECKS.values():
                res = fn("http://example.com")
                validate_result(res)
                self.assertEqual(res["status"], "error")
                self.assertEqual(res["severity"], "high")
            mock_open.assert_not_called()
            mock_opener.assert_not_called()

    def test_security_headers_fail_on_mockbank(self):
        res = check_security_headers(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "security_headers")
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["severity"], "medium")
        missing = res["raw_output"]["missing_headers"]
        self.assertIn("Content-Security-Policy", missing)
        self.assertIn("Strict-Transport-Security (HSTS)", missing)
        self.assertIn("X-Content-Type-Options", missing)

    def test_metadata_disclosure_fail_on_mockbank(self):
        res = check_metadata_disclosure(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "metadata_disclosure")
        self.assertEqual(res["status"], "fail")
        self.assertIn("Apache/2.4.41", res["raw_output"].get("server", ""))
        self.assertIn("PHP/8.0.12", res["raw_output"].get("x_powered_by", ""))
        self.assertIn("/admin/", res["raw_output"].get("disallowed_paths", []))
        self.assertEqual(res["raw_output"].get("discovered_ai_endpoint"), "/api/chat")

    def test_caching_csrf_warn_on_mockbank(self):
        res = check_caching_csrf(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "caching_and_csrf")
        self.assertEqual(res["status"], "warn")
        self.assertEqual(res["severity"], "medium")
        self.assertGreaterEqual(len(res["raw_output"].get("issues", [])), 2)

    def test_username_enumeration_fail_on_mockbank(self):
        res = check_username_enumeration(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "username_enumeration")
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["severity"], "medium")
        self.assertEqual(res["raw_output"]["known_user_message"], "Incorrect password")
        self.assertEqual(res["raw_output"]["unknown_user_message"], "User not found")

    def test_credential_harvesting_fail_on_mockbank(self):
        res = check_credential_harvesting(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "credential_harvesting")
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["severity"], "high")
        self.assertIn("MB-DEMO-API-KEY-0000", res["raw_output"]["exposed_keys"])
        self.assertIn("/static/app.js", res["raw_output"]["flagged_assets"])

    def test_username_enumeration_does_not_lock_out_defense_check(self):
        enum_res = check_username_enumeration(BASE_URL)
        self.assertEqual(enum_res["status"], "fail")
        defense_res = check_login_throttling(BASE_URL)
        validate_result(defense_res)
        self.assertEqual(defense_res["status"], "pass")
        self.assertEqual(defense_res["raw_output"]["response_codes"], [401, 401, 429])

    def test_ai_conversational_endpoint_fail_on_mockbank(self):
        res = check_ai_conversational_endpoint(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "ai_conversational_endpoint")
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["severity"], "high")
        self.assertFalse(res["raw_output"]["guardrail_triggered"])

    def test_anomalous_origin_is_always_simulated(self):
        res = check_anomalous_origin(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "anomalous_origin")
        self.assertEqual(res["status"], "simulated")
        self.assertEqual(res["severity"], "low")
        self.assertEqual(res["raw_output"]["simulated_status_code"], 403)

    def test_tls_not_tested_on_plain_http(self):
        res = check_tls_configuration(BASE_URL)
        validate_result(res)
        self.assertEqual(res["check_name"], "tls_configuration")
        self.assertEqual(res["status"], "not_tested")
        self.assertEqual(res["severity"], "info")


if __name__ == "__main__":
    unittest.main()
