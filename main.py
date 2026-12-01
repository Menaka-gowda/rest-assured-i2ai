"""Local MockBank CLI runner. Owner: Moustafa.

MockBank is started separately with ``python -m mockbank.server``.
Exit codes: 0 = completed, 1 = execution/output error, 2 = invalid arguments.
Security findings marked fail/warn do not themselves mean the runner failed.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import urllib.request
from urllib.parse import urljoin

from agent.agent import ReconAgent
from defense import check_login_throttling
from recon.base import ALLOWED_STATUS, is_local_target, validate_result
from report.generator import save_reports

DEFAULT_TARGET = "http://127.0.0.1:8000"


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Require a direct response from the local health endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_mockbank(target_url):
    """Check fixture identity before running tools; use no proxy or redirects."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirects()
    )
    with opener.open(urljoin(target_url, "/health"), timeout=3) as response:
        health = json.loads(response.read(65536).decode("utf-8"))
    if (
        not isinstance(health, dict)
        or health.get("status") != "healthy"
        or health.get("service") != "mockbank-treasury-core"
    ):
        raise ValueError("The local service did not identify itself as healthy MockBank.")


def main(argv=None):
    """Run the CLI; accepting argv also lets integration tests call it."""
    parser = argparse.ArgumentParser(
        description="Run the current recon agent against local MockBank and save reports."
    )
    parser.add_argument(
        "--target",
        default=os.environ.get("MOCKBANK_URL", DEFAULT_TARGET),
        help="MockBank URL (default: MOCKBANK_URL environment variable or %(default)s)",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("outputs"),
        help="Output folder, relative to the current directory (default: %(default)s)",
    )
    parser.add_argument(
        "--no-llm", action="store_true",
        help="Run deterministic local checks without making model API calls",
    )
    args = parser.parse_args(argv)
    target = args.target.strip()
    if not is_local_target(target):
        parser.error("--target must be an HTTP(S) URL on localhost or 127.0.0.1, without credentials.")

    print(f"Target: {target}")
    print("Defense check: at most three fixed synthetic login attempts.")
    print("Checking MockBank availability...", flush=True)
    try:
        check_mockbank(target)
    except Exception as exc:
        print(f"Error: MockBank preflight failed: {exc}", file=sys.stderr)
        print(
            "Start MockBank in another terminal: python -m mockbank.server\n"
            "For a custom port: python -m mockbank.server PORT; use the same port in --target.",
            file=sys.stderr,
        )
        return 1

    print("Running recon checks...", flush=True)
    try:
        data = ReconAgent(target_url=target).run(use_llm=False if args.no_llm else None)
        if not isinstance(data, dict):
            raise ValueError("Agent output must be a dictionary.")
        mode = data.get("mode", "unknown")
        print(f"Agent mode: {mode}")
        if mode == "deterministic":
            print("Using deterministic local checks; no live model calls were used.")
        elif mode.startswith("deterministic_fallback"):
            print(
                "Warning: model execution failed; using deterministic local checks. "
                "This run does not demonstrate live LLM tool selection.",
                file=sys.stderr,
            )
        results = data.get("results")
        if not isinstance(results, list) or not results:
            raise ValueError("Agent output must contain a non-empty results list.")
        if not isinstance(data.get("trace"), list):
            raise ValueError("Agent output must contain a trace list.")
        for result in results:
            validate_result(result)
            if result["target"] != target:
                raise ValueError("A check returned a result for a different target.")
        print("Running bounded login defense check...", flush=True)
        defense_result = check_login_throttling(target)
        validate_result(defense_result)
        if defense_result["target"] != target:
            raise ValueError("The defense check returned a result for a different target.")
        results.append(defense_result)
        # The CLI invokes this check after the agent; label its origin explicitly.
        data["trace"].append({
            "step": len(data["trace"]) + 1,
            "timestamp": defense_result["timestamp"],
            "source": "cli",
            "action": "call_tool: credential_dumping_throttling",
            "observation": {
                key: defense_result[key]
                for key in ("check_name", "status", "severity", "evidence")
            },
        })
    except Exception as exc:
        print(f"Error: Recon execution failed: {exc}", file=sys.stderr)
        return 1

    for result in results:
        print(f"  {result['check_name']}: {result['status']} ({result['severity']})")
    counts = Counter(result["status"] for result in results)
    print("Summary: " + ", ".join(f"{counts[status]} {status}" for status in ALLOWED_STATUS if counts[status]))

    try:
        output_dir = args.output_dir.expanduser().resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        results_path = output_dir / "results.json"
        trace_path = output_dir / "trace.json"
        results_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        trace_path.write_text(json.dumps(data["trace"], indent=2) + "\n", encoding="utf-8")
        md_path, html_path = save_reports(target, results, output_dir=str(output_dir))
    except Exception as exc:
        print(f"Error: Could not save all outputs: {exc}", file=sys.stderr)
        return 1

    print("Saved outputs (same filenames are replaced on each run):")
    for path in (results_path, trace_path, md_path, html_path):
        print(f"  {path}")
    if counts["error"]:
        print("Run finished with check errors; inspect results.json.", file=sys.stderr)
        return 1
    print("Run complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
