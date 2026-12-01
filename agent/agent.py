"""LLM Tool-Calling Reconnaissance Agent.

Orchestrates allowlisted, read-only security checks against MockBank on localhost.
Supports live OpenAI function-calling (e.g., gpt-4o-mini) when an API key or client
is configured, with an automatic evidence-driven deterministic fallback for offline
environments and CI. Enforces strict tool allowlisting and is_local_target() checks.

Owner: Menaka (ME-2, ME-3, ME-5, ME-7)
Handoffs: H-05 to Moustafa (CLI interface), H-14 to Moustafa & Justin (trace/reports)
"""

import argparse
from datetime import datetime, timezone
import json
import os
import threading
import time
from urllib.parse import urlparse

from recon.base import is_local_target, make_result
from recon.checks import (  # noqa: F401  (re-exported for existing importers/tests)
    check_ai_conversational_endpoint,
    check_anomalous_origin,
    check_caching_csrf,
    check_credential_harvesting,
    check_metadata_disclosure,
    check_security_headers,
    check_tls_configuration,
    check_username_enumeration,
)


# Registry of available allowlisted tools. All eight recon checks live in recon/checks.py.
ALLOWLISTED_TOOLS = {
    "security_headers": check_security_headers,
    "metadata_disclosure": check_metadata_disclosure,
    "caching_and_csrf": check_caching_csrf,
    "username_enumeration": check_username_enumeration,
    "credential_harvesting": check_credential_harvesting,
    "ai_conversational_endpoint": check_ai_conversational_endpoint,
    "anomalous_origin": check_anomalous_origin,
    "tls_configuration": check_tls_configuration,
}

TOOL_DESCRIPTIONS = {
    "security_headers": "Audit HTTP response headers on localhost target for CSP, HSTS, and X-Content-Type-Options.",
    "metadata_disclosure": "Inspect server banners, X-Powered-By, /robots.txt disallowed paths, and exposed AI assistant cues.",
    "caching_and_csrf": "Evaluate login form HTTP action scheme and presence of anti-CSRF tokens.",
    "username_enumeration": "Compare synthetic known-user vs unknown-user login error responses for account enumeration cues.",
    "credential_harvesting": "Scan MockBank HTML, linked local JS bundles, and source maps for hardcoded API keys or tokens.",
    "ai_conversational_endpoint": "Probe discovered conversational assistant (/api/chat) for prompt override leakage.",
    "anomalous_origin": "Simulate gateway behavior for anomalous/OFAC X-Forwarded-For headers (reports status='simulated').",
    "tls_configuration": "Check transport layer posture honestly (reports status='not_tested' on localhost plain HTTP).",
}

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": desc,
            "parameters": {
                "type": "object",
                "properties": {
                    "target_url": {
                        "type": "string",
                        "description": "Localhost target URL to inspect (must be http://127.0.0.1:PORT or http://localhost:PORT).",
                    }
                },
                "required": ["target_url"],
            },
        },
    }
    for name, desc in TOOL_DESCRIPTIONS.items()
]


def _load_api_key() -> str:
    """Resolve OpenAI/LLM API key from environment variables or local .env file."""
    key = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY") or ""
    if key.strip():
        return key.strip()
    env_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")
    if os.path.exists(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        if k.strip() in ("OPENAI_API_KEY", "LLM_API_KEY") and v.strip():
                            return v.strip().strip('"').strip("'")
        except OSError:
            pass
    return ""


# ---------------------------------------------------------------------------
# Reconnaissance Agent Class
# ---------------------------------------------------------------------------

class ReconAgent:
    """Autonomous agent that decides and invokes allowlisted recon checks based on evidence."""

    SYSTEM_PROMPT = (
        "You are an automated red-team reconnaissance agent restricted strictly to localhost targets. "
        "Start by calling `security_headers` and `metadata_disclosure` on the target URL. "
        "Use observed findings to decide subsequent allowlisted tool calls: "
        "run `caching_and_csrf` and `username_enumeration` for login forms, `credential_harvesting` "
        "to inspect linked client-side scripts for hardcoded keys, invoke `ai_conversational_endpoint` "
        "if metadata reveals a chat/AI assistant endpoint (/api/chat or TreasuryBot), and verify "
        "transport/origin posture with `tls_configuration` and `anomalous_origin`. Never invent tool "
        "outputs; stop and provide a concise factual summary once your audit checks are complete."
    )

    def __init__(self, target_url="http://127.0.0.1:8000", model=None, api_key=None, client=None):
        self.target_url = target_url
        self.model = model or os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
        self.api_key = api_key if api_key is not None else _load_api_key()
        self.client = client
        self.trace = []
        self.results = []
        self.mode = "deterministic"

    def log_step(self, thought: str, action: str, observation: dict):
        """Record an execution step into the agent's audit trace."""
        self.trace.append({
            "step": len(self.trace) + 1,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "thought": thought,
            "action": action,
            "observation": {
                "check_name": observation.get("check_name"),
                "status": observation.get("status"),
                "severity": observation.get("severity"),
                "evidence": observation.get("evidence"),
            },
        })

    def execute_tool(self, tool_name: str, target_url: str | None = None) -> dict:
        """Execute an allowlisted tool strictly bounded to self.target_url on localhost."""
        if tool_name not in ALLOWLISTED_TOOLS:
            return make_result(
                "allowlist_guard", self.target_url, "error", "high",
                f"Blocked non-allowlisted tool call: '{tool_name}'.",
            )
        effective_target = target_url or self.target_url
        if not is_local_target(effective_target):
            return make_result(
                tool_name, effective_target, "error", "high",
                f"Safety block: Target '{effective_target}' is not on localhost.",
            )
        return ALLOWLISTED_TOOLS[tool_name](effective_target)

    def _run_llm_loop(self, max_steps: int = 10) -> str:
        """Run model-driven tool selection via OpenAI Chat Completions tool calling."""
        client = self.client
        if client is None:
            from openai import OpenAI  # Optional dependency
            client = OpenAI(api_key=self.api_key)

        messages = [
            {"role": "system", "content": self.SYSTEM_PROMPT},
            {"role": "user", "content": f"Audit the authorized localhost target: {self.target_url}"},
        ]

        final_summary = ""
        for _ in range(max_steps):
            response = client.chat.completions.create(
                model=self.model,
                messages=messages,
                tools=TOOL_SCHEMAS,
                tool_choice="auto",
            )
            msg = response.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None) or []

            assistant_entry = {"role": "assistant", "content": msg.content or ""}
            if tool_calls:
                assistant_entry["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                    }
                    for tc in tool_calls
                ]
            messages.append(assistant_entry)

            if not tool_calls:
                final_summary = msg.content or ""
                break

            for tc in tool_calls:
                tool_name = tc.function.name
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                requested_url = args.get("target_url", self.target_url)

                result = self.execute_tool(tool_name, requested_url)
                self.results.append(result)
                thought = msg.content.strip() if msg.content else f"LLM ({self.model}) selected `{tool_name}` based on evolving context."
                self.log_step(thought, f"call_tool: {tool_name}", result)

                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result),
                })

        self.mode = f"llm:{self.model}"
        return final_summary

    def _run_deterministic_plan(self):
        """Run deterministic evidence-driven orchestration when no LLM API key is active."""
        self.mode = "deterministic"

        # Step 1: Perimeter Headers
        res_1 = self.execute_tool("security_headers")
        self.results.append(res_1)
        self.log_step(
            "Begin initial discovery by auditing perimeter defensive HTTP security headers.",
            "call_tool: security_headers",
            res_1,
        )

        # Step 2: Metadata & Server Disclosure
        res_2 = self.execute_tool("metadata_disclosure")
        self.results.append(res_2)
        self.log_step(
            "Perimeter headers inspected. Next inspect server runtime banners, robots.txt, and exposed service markers.",
            "call_tool: metadata_disclosure",
            res_2,
        )

        # Step 3: Caching and CSRF on Login Form
        res_3 = self.execute_tool("caching_and_csrf")
        self.results.append(res_3)
        self.log_step(
            "Metadata analysis reveals web portal structure. Audit login form transmission protocol and anti-CSRF tokens.",
            "call_tool: caching_and_csrf",
            res_3,
        )

        # Step 4: Login Username Enumeration Probe
        res_enum = self.execute_tool("username_enumeration")
        self.results.append(res_enum)
        self.log_step(
            "Login surface confirmed. Compare synthetic known-user vs unknown-user login responses for account enumeration.",
            "call_tool: username_enumeration",
            res_enum,
        )

        # Step 5: Client-Side Credential Harvesting Scan
        res_cred = self.execute_tool("credential_harvesting")
        self.results.append(res_cred)
        self.log_step(
            "Scan client-side HTML and linked local JavaScript bundles for hardcoded API keys or tokens.",
            "call_tool: credential_harvesting",
            res_cred,
        )

        # Step 6: Evidence-Driven Branch — only probe /api/chat if discovered
        raw_meta = res_2.get("raw_output", {})
        if raw_meta.get("discovered_ai_endpoint") or "/api/chat" in str(raw_meta):
            res_ai = self.execute_tool("ai_conversational_endpoint")
            self.results.append(res_ai)
            self.log_step(
                "Metadata disclosed conversational assistant endpoint (/api/chat). Dynamically dispatching AI prompt injection probe.",
                "call_tool: ai_conversational_endpoint",
                res_ai,
            )

        # Step 7: Honest TLS Posture Assessment
        res_tls = self.execute_tool("tls_configuration")
        self.results.append(res_tls)
        self.log_step(
            "Record transport encryption status honestly without faking TLS passes on localhost HTTP.",
            "call_tool: tls_configuration",
            res_tls,
        )

        # Step 8: Simulated Anomalous Origin Probe
        res_origin = self.execute_tool("anomalous_origin")
        self.results.append(res_origin)
        self.log_step(
            "Perform bounded simulated anomalous origin gateway check using synthetic headers.",
            "call_tool: anomalous_origin",
            res_origin,
        )

    def run(self, use_llm: bool | None = None) -> dict:
        """Execute the reconnaissance plan using live LLM tool-calling or deterministic fallback."""
        self.trace = []
        self.results = []

        # Safety gate before any execution
        if not is_local_target(self.target_url):
            err_result = make_result(
                "safety_precheck", self.target_url, "error", "high",
                f"Safety violation: ReconAgent only targets localhost. Target '{self.target_url}' refused.",
            )
            self.results.append(err_result)
            self.log_step("Safety boundary enforced.", "safety_block", err_result)
            return {
                "target": self.target_url,
                "mode": "safety_blocked",
                "total_checks": len(self.results),
                "results": self.results,
                "trace": self.trace,
            }

        should_use_llm = bool(self.client or self.api_key) if use_llm is None else bool(use_llm)
        llm_summary = ""
        if should_use_llm:
            try:
                llm_summary = self._run_llm_loop()
            except Exception as e:
                # Reset partial state on LLM failure and execute clean fallback
                self.trace = []
                self.results = []
                self._run_deterministic_plan()
                self.mode = f"deterministic_fallback ({type(e).__name__})"
        else:
            self._run_deterministic_plan()

        payload = {
            "target": self.target_url,
            "mode": self.mode,
            "total_checks": len(self.results),
            "results": self.results,
            "trace": self.trace,
        }
        if llm_summary:
            payload["summary"] = llm_summary
        return payload


def run_agent(target_url: str = "http://127.0.0.1:8000", use_llm: bool | None = None) -> dict:
    """Convenience entrypoint for CLI integrators (Moustafa H-05)."""
    return ReconAgent(target_url=target_url).run(use_llm=use_llm)


def save_trace(recon_data: dict, output_path: str = "agent/trace.json") -> str:
    """Persist structured agent execution results and trace to JSON."""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(recon_data, f, indent=2)
    return output_path


def _cli():
    parser = argparse.ArgumentParser(description="Run ReconAgent against localhost MockBank (ME-2/ME-5/ME-7).")
    parser.add_argument("--target", default="http://127.0.0.1:8000", help="Target localhost URL.")
    parser.add_argument("--trace-out", default="agent/trace.json", help="Output path for execution trace JSON.")
    parser.add_argument("--report-dir", default="report", help="Directory for sample_report.md and sample_report.html.")
    parser.add_argument("--save-report", action="store_true", help="Also generate Markdown & HTML reports.")
    parser.add_argument("--start-mockbank", action="store_true", help="Start an ephemeral localhost MockBank server during the run.")
    args = parser.parse_args()

    server = None
    if args.start_mockbank:
        from http.server import HTTPServer
        from mockbank.server import MockBankHandler
        parsed = urlparse(args.target)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8000
        if not is_local_target(args.target):
            raise ValueError(f"Refused non-localhost target: {args.target}")
        server = HTTPServer((host, port), MockBankHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.1)

    try:
        data = run_agent(args.target)
        save_trace(data, args.trace_out)
        print(f"[+] ReconAgent finished ({data['mode']}) with {data['total_checks']} checks. Trace saved to {args.trace_out}")
        if args.save_report:
            from report.generator import save_reports
            md_path, html_path = save_reports(args.target, data["results"], output_dir=args.report_dir)
            print(f"[+] Reports saved to {md_path} and {html_path}")
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    _cli()
