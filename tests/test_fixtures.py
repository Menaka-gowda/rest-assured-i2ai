"""Compare real check output with mockbank/fixtures/expected_findings.json.

This is the accuracy basis for the project: every planted condition in the fixture
must be reported by a check with the expected status and severity, and no check may
report a name the fixture does not list.
"""

from http.server import HTTPServer
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

from agent.agent import ReconAgent
from defense.checks import check_login_throttling
from mockbank.server import FAILED_LOGINS, MockBankHandler
from recon.base import validate_result

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "mockbank" / "fixtures" / "expected_findings.json"


class TestFixtureConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = {
            f["check_name"]: f
            for f in json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["expected_findings"]
        }

    def setUp(self):
        # Fresh rate-limit window so the defense check sees a fresh MockBank.
        state = patch.dict(FAILED_LOGINS, {}, clear=True)
        state.start()
        self.addCleanup(state.stop)
        # Never read developer credentials or call a real model in unit tests.
        credentials = patch("agent.agent._load_api_key", return_value="")
        credentials.start()
        self.addCleanup(credentials.stop)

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

    def collect_results(self):
        data = ReconAgent(target_url=self.target).run(use_llm=False)
        results = list(data["results"])
        results.append(check_login_throttling(self.target))
        for result in results:
            validate_result(result)
        return {r["check_name"]: r for r in results}

    def test_check_names_match_fixture_exactly(self):
        actual = self.collect_results()
        self.assertEqual(set(actual), set(self.expected))

    def test_status_and_severity_match_fixture(self):
        actual = self.collect_results()
        for name, expected in self.expected.items():
            with self.subTest(check=name):
                self.assertEqual(actual[name]["status"], expected["expected_status"])
                self.assertEqual(actual[name]["severity"], expected["expected_severity"])


if __name__ == "__main__":
    unittest.main()
