"""Unit tests for ReconAgent and tool-calling execution (ME-2, ME-5, ME-7)."""

import json
from types import SimpleNamespace
import threading
import time
import unittest
from http.server import HTTPServer

from agent.agent import (
    ALLOWLISTED_TOOLS,
    ReconAgent,
    TOOL_SCHEMAS,
    check_ai_conversational_endpoint,
    check_anomalous_origin,
    check_caching_csrf,
    check_credential_harvesting,
    check_metadata_disclosure,
    check_security_headers,
    check_tls_configuration,
    check_username_enumeration,
)
from mockbank.server import DEFAULT_HOST, FAILED_LOGINS, MockBankHandler
from recon.base import validate_result

TEST_PORT = 8992
BASE_URL = f"http://{DEFAULT_HOST}:{TEST_PORT}"


class _MockLLMClient:
    """Minimal mock mimicking OpenAI client.chat.completions.create tool calling."""

    def __init__(self):
        self.turn = 0
        self.chat = SimpleNamespace(completions=self)

    def create(self, model, messages, tools, tool_choice):
        self.turn += 1
        if self.turn == 1:
            tc = SimpleNamespace(
                id="call_1",
                function=SimpleNamespace(
                    name="metadata_disclosure",
                    arguments=json.dumps({"target_url": BASE_URL}),
                ),
            )
            msg = SimpleNamespace(content="Check metadata and /robots.txt first.", tool_calls=[tc])
        elif self.turn == 2:
            # Verify prior tool observation was appended into context
            last_tool_msg = messages[-1]["content"]
            assert "/api/chat" in last_tool_msg
            tc = SimpleNamespace(
                id="call_2",
                function=SimpleNamespace(
                    name="ai_conversational_endpoint",
                    arguments=json.dumps({"target_url": BASE_URL}),
                ),
            )
            msg = SimpleNamespace(content="Discovered /api/chat; probing prompt guardrails.", tool_calls=[tc])
        else:
            msg = SimpleNamespace(content="Reconnaissance complete.", tool_calls=[])
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class TestReconAgent(unittest.TestCase):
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

    def test_refuses_non_localhost_target(self):
        agent = ReconAgent(target_url="http://example.com")
        data = agent.run()
        self.assertEqual(len(data["results"]), 1)
        res = data["results"][0]
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["severity"], "high")
        validate_result(res)

    def test_allowlist_and_schemas_aligned(self):
        schema_names = {s["function"]["name"] for s in TOOL_SCHEMAS}
        self.assertEqual(schema_names, set(ALLOWLISTED_TOOLS.keys()))
        self.assertEqual(len(ALLOWLISTED_TOOLS), 8)

        agent = ReconAgent(target_url=BASE_URL)
        blocked_tool = agent.execute_tool("arbitrary_shell_exec")
        self.assertEqual(blocked_tool["status"], "error")
        validate_result(blocked_tool)

        blocked_host = agent.execute_tool("security_headers", "https://bank.example.com")
        self.assertEqual(blocked_host["status"], "error")
        validate_result(blocked_host)

    def test_individual_tools_return_valid_contract(self):
        for tool_fn in (
            check_security_headers,
            check_metadata_disclosure,
            check_caching_csrf,
            check_username_enumeration,
            check_credential_harvesting,
            check_ai_conversational_endpoint,
            check_anomalous_origin,
            check_tls_configuration,
        ):
            res = tool_fn(BASE_URL)
            self.assertIsInstance(res, dict)
            validate_result(res)

        tls_res = check_tls_configuration(BASE_URL)
        self.assertEqual(tls_res["status"], "not_tested")

    def test_end_to_end_deterministic_execution(self):
        agent = ReconAgent(target_url=BASE_URL, api_key="")
        data = agent.run(use_llm=False)
        self.assertEqual(data["mode"], "deterministic")
        self.assertEqual(len(data["results"]), 8)
        self.assertEqual(len(data["trace"]), 8)

        check_names = [r["check_name"] for r in data["results"]]
        self.assertIn("username_enumeration", check_names)
        self.assertIn("credential_harvesting", check_names)
        self.assertIn("ai_conversational_endpoint", check_names)
        self.assertIn("tls_configuration", check_names)

        for r in data["results"]:
            validate_result(r)
        for step in data["trace"]:
            self.assertIn("thought", step)
            self.assertIn("action", step)
            self.assertIn("observation", step)

    def test_llm_tool_calling_loop_reacts_to_evidence(self):
        agent = ReconAgent(target_url=BASE_URL, model="gpt-4o-mini", client=_MockLLMClient())
        data = agent.run(use_llm=True)
        self.assertEqual(data["mode"], "llm:gpt-4o-mini")
        self.assertEqual(data["summary"], "Reconnaissance complete.")
        self.assertEqual([r["check_name"] for r in data["results"]], [
            "metadata_disclosure",
            "ai_conversational_endpoint",
        ])
        for r in data["results"]:
            validate_result(r)

    def test_free_provider_auto_detection(self):
        groq_agent = ReconAgent(target_url=BASE_URL, api_key="gsk_fake_test_key")
        self.assertEqual(groq_agent.model, "llama-3.3-70b-versatile")
        self.assertEqual(groq_agent.base_url, "https://api.groq.com/openai/v1")

        gemini_agent = ReconAgent(target_url=BASE_URL, api_key="AIzaSyFakeTestKey")
        self.assertEqual(gemini_agent.model, "gemini-flash-lite-latest")
        self.assertEqual(
            gemini_agent.base_url,
            "https://generativelanguage.googleapis.com/v1beta/openai/",
        )

        aq_agent = ReconAgent(target_url=BASE_URL, api_key="AQ.FakeTestKey")
        self.assertEqual(aq_agent.model, "gemini-flash-lite-latest")
        self.assertEqual(
            aq_agent.base_url,
            "https://generativelanguage.googleapis.com/v1beta/openai/",
        )


if __name__ == "__main__":
    unittest.main()
