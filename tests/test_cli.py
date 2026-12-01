"""Integration coverage for Moustafa's local CLI runner."""

from contextlib import redirect_stderr, redirect_stdout
from http.server import HTTPServer
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from unittest.mock import Mock
from urllib.error import URLError

import main as cli
from agent.agent import ReconAgent
from mockbank.server import FAILED_LOGINS, MockBankHandler
from recon.base import make_result, validate_result

ROOT = Path(__file__).resolve().parents[1]


class TestCLI(unittest.TestCase):
    def setUp(self):
        state = patch.dict(FAILED_LOGINS, {}, clear=True)
        state.start()
        self.addCleanup(state.stop)
        # Never read developer credentials or call a real model in unit tests.
        credentials = patch("agent.agent._load_api_key", return_value="")
        self.key_loader = credentials.start()
        self.addCleanup(credentials.stop)

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockBankHandler)
        cls.target = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def run_cli(self, output_dir, extra_args=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main([
                "--target", self.target, "--output-dir", str(output_dir),
                *(extra_args or []),
            ])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_command_runs_real_agent_and_writes_all_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            process = subprocess.run(
                [sys.executable, "main.py", "--no-llm", "--target", self.target, "--output-dir", folder],
                cwd=ROOT, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertIn("Agent mode: deterministic", process.stdout)
            results = json.loads((Path(folder) / "results.json").read_text())
            trace = json.loads((Path(folder) / "trace.json").read_text())
            self.assertGreaterEqual(len(results), 5)
            self.assertEqual(len(results), len(trace))
            for result in results:
                validate_result(result)
                self.assertEqual(result["target"], self.target)
            self.assertTrue(any(result["status"] == "fail" for result in results))
            defense = next(r for r in results if r["check_name"] == "credential_dumping_throttling")
            self.assertEqual(defense["status"], "pass")
            self.assertEqual(defense["raw_output"]["attempts_sent"], 3)
            self.assertEqual(defense["raw_output"]["response_codes"], [401, 401, 429])
            self.assertEqual(trace[-1]["source"], "cli")
            for filename in ("sample_report.md", "sample_report.html"):
                self.assertTrue((Path(folder) / filename).is_file())

    def test_missing_credentials_runs_local_checks_without_model_calls(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(ReconAgent, "_run_llm_loop") as llm:
                code, stdout, stderr = self.run_cli(folder)
                llm.assert_not_called()
            self.key_loader.assert_called_once()
            self.assertEqual(code, 0, stderr)
            self.assertIn("Agent mode: deterministic", stdout)
            self.assertIn("no live model calls were used", stdout)
            self.assertNotIn("model execution failed", stderr)
            results = json.loads((Path(folder) / "results.json").read_text())
            self.assertEqual(len(results), 9)  # Eight recon checks plus CLI defense.
            self.assertTrue((Path(folder) / "sample_report.html").is_file())

    def test_model_errors_complete_with_labeled_fallback_and_valid_outputs(self):
        for failure in (TimeoutError("simulated timeout"), PermissionError("simulated invalid key")):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as folder:
                FAILED_LOGINS.clear()
                client = Mock()
                client.chat.completions.create.side_effect = failure
                agent = ReconAgent(target_url=self.target, api_key="synthetic-test-key", client=client)
                # Inject only the model client; the agent, tools, defense check,
                # result validation, and report writing all run normally.
                with patch("main.ReconAgent", return_value=agent):
                    code, stdout, stderr = self.run_cli(folder)
                client.chat.completions.create.assert_called_once()
                self.assertEqual(code, 0, stderr)
                self.assertIn(f"Agent mode: deterministic_fallback ({type(failure).__name__})", stdout)
                self.assertIn("model execution failed", stderr)
                self.assertIn("does not demonstrate live LLM tool selection", stderr)
                self.assertNotIn("Traceback", stderr)
                results = json.loads((Path(folder) / "results.json").read_text())
                trace = json.loads((Path(folder) / "trace.json").read_text())
                self.assertEqual(len(results), 9)
                self.assertEqual(len(trace), 9)
                for result in results:
                    validate_result(result)
                self.assertEqual(trace[-1]["source"], "cli")
                for filename in ("sample_report.md", "sample_report.html"):
                    self.assertTrue((Path(folder) / filename).is_file())

    def test_no_llm_option_overrides_configured_credentials(self):
        self.key_loader.return_value = "synthetic-test-key"
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(ReconAgent, "_run_llm_loop") as llm:
                code, stdout, stderr = self.run_cli(folder, ["--no-llm"])
                llm.assert_not_called()
            self.assertEqual(code, 0, stderr)
            self.assertIn("Agent mode: deterministic", stdout)

    def test_external_target_rejected_before_network_or_agent(self):
        with patch("main.check_mockbank") as health, patch("main.ReconAgent") as agent:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                cli.main(["--target", "http://example.com"])
            self.assertEqual(error.exception.code, 2)
            health.assert_not_called()
            agent.assert_not_called()

    def test_unavailable_server_gives_startup_guidance(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "unused"
            with patch("main.check_mockbank", side_effect=URLError("Connection refused")):
                with patch("main.ReconAgent") as agent:
                    code, _, stderr = self.run_cli(output)
                    agent.assert_not_called()
            self.assertEqual(code, 1)
            self.assertIn("python -m mockbank.server", stderr)
            self.assertFalse(output.exists())

    def test_malformed_result_does_not_generate_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch("main.ReconAgent") as agent, patch("main.save_reports") as save:
                agent.return_value.run.return_value = {"results": [{}], "trace": []}
                code, _, stderr = self.run_cli(folder)
                save.assert_not_called()
            self.assertEqual(code, 1)
            self.assertIn("missing required field", stderr)

    def test_agent_exception_is_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch("main.ReconAgent") as agent:
                agent.return_value.run.side_effect = RuntimeError("Tool unavailable")
                code, _, stderr = self.run_cli(folder)
            self.assertEqual(code, 1)
            self.assertIn("Tool unavailable", stderr)
            self.assertNotIn("Traceback", stderr)

    def test_check_errors_are_saved_but_return_nonzero(self):
        with tempfile.TemporaryDirectory() as folder:
            result = make_result("example", self.target, "error", "low", "Request timed out.")
            with patch("main.ReconAgent") as agent:
                agent.return_value.run.return_value = {"results": [result], "trace": []}
                code, _, stderr = self.run_cli(folder)
            self.assertEqual(code, 1)
            self.assertIn("check errors", stderr)
            saved = json.loads((Path(folder) / "results.json").read_text())
            self.assertEqual(saved[0], result)
            self.assertEqual(saved[-1]["check_name"], "credential_dumping_throttling")

    def test_output_path_is_a_file_gives_clear_error(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "occupied"
            output.write_text("keep this file")
            code, _, stderr = self.run_cli(output)
            self.assertEqual(code, 1)
            self.assertIn("Could not save all outputs", stderr)
            self.assertEqual(output.read_text(), "keep this file")


if __name__ == "__main__":
    unittest.main()
