# agent/

**Owner:** Menaka (ME-2, ME-3, ME-5, ME-7)  
**Handoffs:** H-05 to Moustafa (CLI integration interface), H-14 to Moustafa & Justin (trace evidence)

## Overview

The `ReconAgent` orchestrates 8 allowlisted reconnaissance tools against MockBank on `http://127.0.0.1:8000`. All eight checks are defined in `recon/checks.py` (owned by Kidus); the agent only chooses which ones to call and records the trace.

It supports:
- **Live LLM Tool-Calling (`gpt-4o-mini`):** When `OPENAI_API_KEY` (or `LLM_API_KEY`) is configured in the environment or `.env`, the OpenAI client iteratively selects allowlisted tools based on prior tool observations.
- **Deterministic Evidence-Driven Fallback:** When offline or without an API key, the agent still executes evidence-driven branching (e.g., only probing `/api/chat` when metadata discovers an AI assistant endpoint) and preserves an identical trace schema.

## Allowlisted Tools (8)
1. `security_headers` (`recon.checks.check_security_headers`)
2. `metadata_disclosure` (`recon.checks.check_metadata_disclosure`)
3. `caching_and_csrf` (`recon.checks.check_caching_csrf`)
4. `username_enumeration` (`recon.checks.check_username_enumeration`)
5. `credential_harvesting` (`recon.checks.check_credential_harvesting`)
6. `ai_conversational_endpoint` (`recon.checks.check_ai_conversational_endpoint`)
7. `tls_configuration` (`recon.checks.check_tls_configuration` — reports `not_tested` on localhost HTTP)
8. `anomalous_origin` (`recon.checks.check_anomalous_origin` — reports `simulated` via local header injection)

## CLI Integrator Interface (for Moustafa, `main.py`)

```python
from agent.agent import ReconAgent, run_agent, save_trace

# Quick helper or class interface (enforces localhost only)
recon_data = run_agent(target_url="http://127.0.0.1:8000")

results_list = recon_data["results"]      # Every item adheres to docs/contract.md
execution_trace = recon_data["trace"]     # Step-by-step thought, action, observation
```

## End-to-End Demo Rehearsal (ME-7)

Run the complete local demo (spawning an ephemeral MockBank on `http://127.0.0.1:8000`, capturing `agent/trace.json`, and writing `report/sample_report.md` & `report/sample_report.html`):

```bash
python -m agent --start-mockbank --save-report
```

## Safety Boundaries
- **Localhost Only:** Every check enforces `is_local_target(target_url)`. Any non-localhost URL is rejected immediately with an `error` status.
- **Strict Allowlist Guard:** `ReconAgent.execute_tool` refuses any non-allowlisted tool invocation.
- **Honest Labeling:** Unverifiable localhost checks report `not_tested` (`tls_configuration`) or `simulated` (`anomalous_origin`), never a fake `pass`.
