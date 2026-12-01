"""KI-7 smoke tests: full check catalog contract validation, local-target bounds, and unreachable-target handling."""

from http.server import HTTPServer
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch

from defense.checks import check_login_throttling
from mockbank.server import FAILED_LOGINS, MockBankHandler
from recon.base import ALLOWED_SEVERITY, ALLOWED_STATUS, is_local_target, validate_result
from recon.checks import RECON_CHECKS

CONTRACT_DOC = Path(__file__).resolve().parents[1] / "docs" / "contract.md"


def _unused_local_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


class TestCatalogSmoke(unittest.TestCase):
    def setUp(self):
        state = patch.dict(FAILED_LOGINS, {}, clear=True)
        state.start()
        self.addCleanup(state.stop)

        server = HTTPServer(("127.0.0.1", 0), MockBankHandler)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()

        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        self.addCleanup(close)
        self.target = f"http://127.0.0.1:{server.server_port}"

    def test_every_check_validates_and_stays_local_against_mockbank(self):
        all_checks = list(RECON_CHECKS.items()) + [
            ("credential_dumping_throttling", check_login_throttling)
        ]
        self.assertEqual(len(all_checks), 9)

        for expected_name, check_fn in all_checks:
            with self.subTest(check=expected_name):
                res = check_fn(self.target)
                validate_result(res)
                self.assertEqual(res["check_name"], expected_name)
                self.assertTrue(is_local_target(res["target"]))
                self.assertEqual(res["target"], self.target)
                self.assertNotEqual(res["status"], "error")

    def test_unreachable_target_returns_error_without_crashing(self):
        dead_url = _unused_local_url()
        all_checks = list(RECON_CHECKS.items()) + [
            ("credential_dumping_throttling", check_login_throttling)
        ]

        for expected_name, check_fn in all_checks:
            with self.subTest(check=expected_name):
                res = check_fn(dead_url)
                validate_result(res)
                self.assertEqual(res["check_name"], expected_name)
                self.assertTrue(is_local_target(res["target"]))
                if expected_name == "tls_configuration":
                    # Scheme-only offline check on plain HTTP never opens a socket.
                    self.assertEqual(res["status"], "not_tested")
                else:
                    self.assertEqual(res["status"], "error")

    def test_contract_doc_matches_allowed_statuses_severities_and_catalog(self):
        doc_text = CONTRACT_DOC.read_text(encoding="utf-8")
        for status in ALLOWED_STATUS:
            self.assertIn(f"`{status}`", doc_text)
        for severity in ALLOWED_SEVERITY:
            self.assertIn(f"`{severity}`", doc_text)
        for check_name in (*RECON_CHECKS.keys(), "credential_dumping_throttling"):
            self.assertIn(f"`{check_name}`", doc_text)


if __name__ == "__main__":
    unittest.main()
