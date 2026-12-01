"""Unit tests for KI-3 recon checks against MockBank."""

import threading
import time
import unittest
from http.server import HTTPServer

from mockbank.server import DEFAULT_HOST, MockBankHandler
from recon.base import validate_result
from recon.checks import (
    RECON_CHECKS,
    check_ai_conversational_endpoint,
    check_anomalous_origin,
    check_caching_csrf,
    check_metadata_disclosure,
    check_security_headers,
    check_tls_configuration,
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

    def test_catalog_has_all_six_checks(self):
        self.assertEqual(
            set(RECON_CHECKS),
            {
                "security_headers",
                "metadata_disclosure",
                "caching_and_csrf",
                "ai_conversational_endpoint",
                "anomalous_origin",
                "tls_configuration",
            },
        )
        for name, fn in RECON_CHECKS.items():
            self.assertTrue(callable(fn), name)

    def test_refuses_non_localhost(self):
        for fn in RECON_CHECKS.values():
            res = fn("http://example.com")
            validate_result(res)
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["severity"], "high")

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
