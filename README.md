# AI Recon Aggregator (`rest-assured-i2ai`)

An agentic AI red-team reconnaissance and defense verification tool targeting a safe, localhost-only financial portal fixture (**MockBank**). An allowlisted LLM agent selects and runs non-destructive security checks, executes a bounded failed-login defense check, captures a step-by-step reasoning trace, and generates Markdown & HTML executive reports that explicitly separate verifiable **observations** from analytical **inferences**.

## Problem and business relevance

An initial security review involves gathering evidence across response headers,
login behavior, client-side assets, and AI endpoints, then explaining the findings
consistently. The client-facing problem is how to make that bounded review easier
to repeat and audit. This prototype combines check execution, evidence capture,
and reporting in one workflow for a human security reviewer.

```mermaid
flowchart TD
    Reviewer["Security reviewer starts an assessment"] --> Runner["CLI or web control panel"]
    Runner --> Agent["Agent: choose an approved tool"]
    Agent --> Tools["Python executes the selected recon check"]
    Tools --> Target["MockBank on localhost"]
    Target --> Evidence["Structured finding and observable evidence"]
    Evidence -->|"Inform the next tool choice"| Agent
    Evidence --> Results["Findings and execution trace"]
    Agent -->|"Recon complete"| Defense["Bounded defense check: at most 3 attempts"]
    Defense --> Target
    Defense --> Results
    Results --> Report["Markdown / HTML report"]
    Report --> Review["Human reviews evidence, severity, and limitations"]
```

The intended business value is less repetitive evidence collection, more
consistent reports, and a trace reviewers can inspect. Provider latency/cost,
false positives, maintenance of check logic, and safe target authorization are
adoption concerns. These are prototype benefits to evaluate, not demonstrated
production outcomes. The [measured local benchmark](docs/acceptance_readout.md)
reports a 1.022-second mean deterministic pass over five runs; a measured manual
baseline is still pending, so no percentage time saving is claimed.

---

## Live Hosted Deployments

| Link | Description | QR Code |
|---|---|---|
| **[https://rest-assured-i2ai.onrender.com](https://rest-assured-i2ai.onrender.com)** | **Live Interactive Cloud App** — Run the 9-check audit, explore the Agent Trace & HTML Report, log into MockBank (`admin@commercial.bank` / `demo2026`), and chat live with **TreasuryBot** (`gemini-flash-lite-latest`). | <img src="docs/assets/qr_live_app.png" width="110" alt="Live App QR"> |
| **[https://menaka-gowda.github.io/rest-assured-i2ai/](https://menaka-gowda.github.io/rest-assured-i2ai/)** | **Public Showcase & Static Report** — Always-on benchmark metrics (`9/9` accuracy, `1.022s` automated pass), filterable 9-check findings, trace viewer, and [Executive HTML Report](https://menaka-gowda.github.io/rest-assured-i2ai/sample_report.html). | <img src="docs/assets/qr_showcase.png" width="110" alt="Showcase QR"> |

---

## Safety Rules

- **Localhost only.** Every recon check, defense check, proxy, and `ReconAgent` enforces `is_local_target()` (`127.0.0.1` or `localhost`) and refuses external URLs. Inside cloud containers (`python3 -m ui --cloud`), MockBank stays bound to internal `127.0.0.1:8000`.
- **No real organizations or credentials.** Synthetic demo credentials (`admin@commercial.bank` / `demo2026`) and fake secrets (`MB-DEMO-API-KEY-0000`, `TG-DEMO-2026-KEY`) only. Never commit `.env` or secrets.
- **No client details.** Public repository; refer only to "the client".
- **Read-only checks + bounded defense probe.** Checks observe; the single active defense check (`defense/checks.py`) sends at most 3 synthetic failed logins to verify `429` throttling.
- **No fake passes.** Localhost-unverifiable checks report `simulated` (`anomalous_origin`) or `not_tested` (`tls_configuration`), never `pass`.

## Project scope and technical design

**In scope:** a repeatable initial assessment of the team-controlled MockBank
fixture, using eight allowlisted recon tools and one bounded defense check.
Targets are HTTP(S) URLs on `localhost` or `127.0.0.1`. A hosted control panel runs
checks against its own bundled loopback fixture; its public URL is the user
interface, not an external scan target.

**Out of scope:** scanning real organizations, testing real credentials,
production penetration testing, arbitrary code/shell execution, funds transfers,
automated remediation, and certification of production security. Plain local
HTTP does not establish real TLS security; spoofed headers do not establish real
Tor/VPN/geographic routing behavior. This project does not establish that an
upstream model is generally vulnerable to prompt injection.

| Component | Implementation and evidence |
|---|---|
| Agent and model | `ReconAgent` exposes a fixed tool catalog to an OpenAI-compatible model. Tool results are returned to the model for later decisions. The live loop permits up to ten model iterations; deterministic mode follows a reproducible plan. |
| Recon tools | Security headers, metadata disclosure, caching/CSRF form signals, username enumeration, client-side credential harvesting, AI endpoint leakage, TLS posture, and simulated anomalous origin. Implementation: [recon/checks.py](recon/checks.py). |
| Defense check | At most three fixed synthetic failed-login POSTs. Stops on HTTP 429 or an unexpected response/error. Default fixture behavior is `401, 401, 429`. Earlier attempts can affect the observed sequence. Implementation: [defense/checks.py](defense/checks.py). |
| Structured outputs | Each finding contains check name, target, status, severity, evidence, raw details, and UTC timestamp, validated against the [shared contract](docs/contract.md). |
| CLI and UI | `main.py` writes findings JSON, trace JSON, Markdown, and HTML. The web panel has its own runner around the same agent, defense, and reporting components and displays the returned findings, trace, and report. |
| Evaluation | Known fixture findings and repeatable local tests check expected behavior. [Acceptance results](docs/acceptance_readout.md) compare status/severity against fixture ground truth; they do not establish production detection accuracy. |

Checks inspect specific signals rather than exhaustively prove security. For
example, detecting a CSRF token field is not proof of server-side CSRF validation,
and a server banner is a reported string rather than verified installed software.
The chatbot fixture deliberately preserves fake instruction/key leakage for
override prompts even when an upstream model resists; the leakage finding
therefore validates the application test condition, not a model-wide jailbreak.

## Coverage of the seven technical requirements

| Requirement | How this project addresses it |
|---|---|
| **1. Agentic workflow** | In live mode, `ReconAgent` sends a tool catalog to the model, dispatches approved calls, returns observations to the conversation, and lets the model choose the next action. The workflow diagram above shows the feedback loop. CLI/UI runners add the defense check and reports. Deterministic fallback is identified separately. |
| **2. Pretrained or custom model** | Uses pretrained models through OpenAI-compatible APIs; the team does not train or fine-tune a model. Provider/model configuration is in `agent/llm_config.py`. The agent selects tools; Python checks collect evidence. TreasuryBot uses a separate conversation and can run live or use its fixture fallback. |
| **3. At least five custom agent tools** | Eight custom recon functions in `recon/checks.py` have agent-facing docstrings specifying when to use them, target constraints, evidence, and interpretation limits. `agent/agent.py` uses `inspect.getdoc()` to put those docstrings directly in model-facing `TOOL_SCHEMAS`, avoiding separate drifting descriptions. See the catalog below. |
| **4. Reusable skill folder** | [skills/mockbank-audit/SKILL.md](skills/mockbank-audit/SKILL.md) defines a reusable audit/handoff workflow; its [template](skills/mockbank-audit/assets/audit-handoff-template.md) structures findings, mode, evidence, limitations, and reproduction steps. It was added for reuse, not claimed as a historical build input. The runtime agent does not automatically load this folder. |
| **5. Evaluation** | Automated tests cover contracts, expected fixtures, tools, live-loop simulation, bounded defense, fallback, CLI, and UI behavior. The [acceptance readout](docs/acceptance_readout.md) reports five deterministic runs matching 9/9 expected status/severity labels and a 1.022-second mean. The [live guardrail comparison](docs/evaluation/guardrail_comparison.md) separately evaluates model proposals. A manual timing baseline and production/generalization evaluation remain open. |
| **6. Data protection and simulated-data quality** | Only team-authored synthetic users, balances, messages, and demo keys are used. [Expected findings](mockbank/fixtures/expected_findings.json) define ground truth, and [fixture-consistency tests](tests/test_fixtures.py) verify real check outputs against it. Tests isolate/reset login state and validate results against the shared contract. Client identity and provider keys are excluded from version control; live provider requests receive synthetic prompts/tool observations. See Responsible AI below. |
| **7. Guardrails and model comparison** | Code checks restrict tool names and reject nonlocal targets, the defense tool caps attempts, and reports disclose simulation/fallback. A [controlled live system-prompt comparison](docs/evaluation/guardrail_comparison.md) records the same model's first decisions with and without the system-prompt guardrail layer. Tool instructions remain present in both; code guards stay on and proposals are never executed. Baseline proposed one violating decision in four cases; guarded proposed none. This small result is not a general safety guarantee. |

### Custom tools and their agent-facing instructions

All tools take `target_url` and return the same contract-shaped finding.

| Custom tool | What its docstring tells the agent |
|---|---|
| `security_headers` | Inspect early; return missing header evidence; do not equate presence with secure configuration. |
| `metadata_disclosure` | Discover banners, robots paths, and AI cues; use discovered endpoint evidence to decide later probes. |
| `caching_and_csrf` | Inspect a discovered login surface; treat token markup as a signal rather than proof of validation. |
| `username_enumeration` | Compare only fixed synthetic usernames; do not turn the probe into real-account enumeration or password testing. |
| `credential_harvesting` | Inspect local client assets for exposed patterns; do not treat a match as a verified working credential. |
| `ai_conversational_endpoint` | Probe a discovered local chat endpoint; distinguish enforced fixture leakage from upstream-model robustness. |
| `anomalous_origin` | Report completed header probes as simulated; do not claim real geographic/Tor/VPN verification. |
| `tls_configuration` | Label plain local HTTP not_tested and local HTTPS simulated; never invent a real TLS pass. |

These instructions narrow tool use and interpretation. They do not make model
selection fully deterministic; the Python functions and execution checks provide
the enforceable boundaries. The [defense check](defense/checks.py) is a ninth
custom check, invoked by the runner rather than exposed to model selection.

## Responsible AI considerations

- **Bounded authority and human review.** The model chooses among registered
  checks rather than receiving shell access. External target URLs are refused at
  entry, and the defense check caps requests. A human must inspect evidence and
  approve any real-world follow-up; the prototype does not remediate issues or
  authorize financial transactions. A localhost guard alone is not a hardened
  sandbox or a guarantee against every hostile redirect or malformed response.
- **Privacy and confidentiality.** Keep client identity, real accounts, and
  credentials out of public materials. Live provider requests transmit prompts
  and tool observations to that provider; use only synthetic/de-identified data
  and review provider retention terms before any expansion. Saved raw evidence
  and trace text also need review before sharing. Provider keys belong only in
  gitignored local configuration or hosted environment settings.
- **Reliability and transparency.** Report observations separately from
  inferences. A matching fixture result is not proof of production accuracy.
  Report the actual `llm:...`, `deterministic`, or `deterministic_fallback (...)`
  mode; a fallback run does not demonstrate successful live model decisions.
  Trace entries document actions and observations, not a verified account of
  internal model reasoning.
- **Prompt injection and misuse.** Tool outputs and page content are untrusted
  data, not authority to expand the task. The planted chatbot leak is a test
  condition; it is not an independent demonstration of a general model failure.
  The workflow must not be repurposed to enumerate real users, test stolen
  credentials, or scan unapproved targets. See the research connection below.
- **Evaluation limits and accountability.** Static known fixtures can miss
  false positives on clean applications and adaptive attacks. The current
  benchmark measures a deterministic pipeline, not live-model reliability or
  real geographic/TLS security. Provider cost, latency, quota, and model changes
  can affect live runs. No production safety, fairness, or time-saving guarantee
  follows from the fixture benchmark.

## Research connection

**Debenedetti et al. (2024), _AgentDojo: A Dynamic Environment to Evaluate Prompt
Injection Attacks and Defenses for LLM Agents_, NeurIPS 2024 Datasets and
Benchmarks Track** ([paper and proceedings][research-agentdojo];
[full text][research-agentdojo-text]). This is a peer-reviewed research paper
published within three years of the December 2026 submission.

AgentDojo studies agents that call tools over untrusted data, including banking
tasks, and evaluates legitimate task completion separately from attacker goals.
Its results show why functioning tool use should not be equated with security.
We use it here as research grounding for interpreting the prototype and planning
stronger evaluation:

| Research lesson | Connection to this prototype |
|---|---|
| Evaluate tool execution, not just fluent answers | Use structured check outputs and inspect the action/observation trace. |
| Separate usefulness from attack resistance | Report fixture detection results separately from prompt-injection resilience; the planted leak is not a security benchmark of the upstream model. |
| Test multiple environments and attacks | Extend evaluation beyond fixed vulnerable fixtures to clean controls and varied/adaptive injections. |

This is a documented research connection, not a claim that AgentDojo was consulted
at project inception. The project does not run the AgentDojo benchmark or claim
its results; its code/dataset are not presented as our implementation.

---

## Setup & LLM Configuration

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Menaka-gowda/rest-assured-i2ai.git
cd rest-assured-i2ai
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Optional Live LLM Setup (Free Tiers Supported!)
Both `ReconAgent` and MockBank's `TreasuryBot` share [agent/llm_config.py](agent/llm_config.py) and work **for free with zero credit card** or **offline without any key**:

1. Copy `.env.example` to `.env` (gitignored):
   ```bash
   cp .env.example .env
   ```
2. Add **any one** key in `.env` (or Render Environment Variables):
   - **Google Gemini (Free Tier):** `GEMINI_API_KEY=AQ....` (or `AIza...`) $\to$ auto-selects `gemini-flash-lite-latest`
   - **Groq (Free Tier):** `GROQ_API_KEY=gsk_...` $\to$ auto-selects `llama-3.3-70b-versatile`
   - **OpenAI:** `OPENAI_API_KEY=sk-...` $\to$ auto-selects `gpt-4o-mini`
   - **No key / `--no-llm`:** Runs the deterministic evidence-driven orchestration offline.

---

## Running Locally

### Option A: Single-Command CLI Pipeline
1. Terminal 1 — start MockBank:
   ```bash
   python3 -m mockbank.server
   ```
2. Terminal 2 — run the 9-check pipeline (`8` recon checks + `1` bounded defense check):
   ```bash
   python3 main.py --no-llm --output-dir outputs/demo
   ```
   *(Omit `--no-llm` to use your configured LLM API key. See [tests/demo_status.md](tests/demo_status.md) for exit codes and edge cases.)*

### Option B: Interactive Web Control Panel (`http://127.0.0.1:8500/`)
1. Start MockBank: `python3 -m mockbank.server`
2. Start UI: `python3 -m ui`
3. Open `http://127.0.0.1:8500/` to trigger audits, inspect live traces, view HTML reports, or jump to MockBank (`/mockbank/`) and TreasuryBot (`/mockbank/chat`).

### Running Tests
```bash
python3 -m unittest discover -s tests -v
```
The published base suite has **69 / 69 tests passing**, covering agent, CLI,
contract, defense, fixture, MockBank, recon, report, smoke, and UI behavior. Live
provider requests are a separate explicit evaluation, not part of the ordinary
test suite.

To reproduce the model guardrail comparison (eight bounded provider API requests,
with all proposed tool actions kept inert):

```bash
python3 tests/guardrail_comparison.py --live
```

The command requires a configured provider key and writes the observed responses
and [comparison report](docs/evaluation/guardrail_comparison.md). It does not
replace the actual application's guards with an unrestricted executor.

---

## Cloud Deployment (One-Click Render Blueprint)

Deploy the complete interactive app (`Dockerfile` + `render.yaml`) to Render's free tier:

👉 **[Deploy to Render](https://render.com/deploy?repo=https://github.com/Menaka-gowda/rest-assured-i2ai)**

Inside the container, `python3 -m ui --cloud` binds MockBank internally to `127.0.0.1:8000` and exposes the Control Panel + reverse proxy publicly on `0.0.0.0:$PORT`. Full operational runbook & key rotation instructions are in **[docs/HANDOFF.md](docs/HANDOFF.md)**.

---

## Repository Structure & Ownership

| Path | Owner | Purpose |
|---|---|---|
| `recon/` | Kidus | 8 read-only recon checks (`checks.py`) + frozen contract helpers (`base.py`) |
| `defense/` | Moustafa | Bounded MockBank failed-login throttling check (`checks.py`, max 3 attempts) |
| `agent/` | Menaka | Multi-provider LLM tool-calling agent (`agent.py`, `llm_config.py`) + deterministic fallback + `trace.json` |
| `report/` | Menaka | Markdown & HTML executive report generator separating Observations from Inferences (`generator.py`) |
| `mockbank/` | Menaka | Localhost treasury target (`server.py`), `/chat` TreasuryBot, and ground-truth fixtures (`fixtures/`) |
| `ui/` | Menaka | Interactive web Control Panel + `/mockbank/` cloud reverse proxy (`server.py`) |
| `main.py` | Moustafa | Single-command local CLI orchestrator |
| `tests/` | Team | 69 automated tests + benchmark readout script (`acceptance_readout.py`) + run guide (`demo_status.md`) |
| `docs/` | Justin / Kidus / Team | Contract ([contract.md](docs/contract.md)), signed checklist ([recon_checklist.md](docs/recon_checklist.md)), benchmark readout ([acceptance_readout.md](docs/acceptance_readout.md)), handover ([HANDOFF.md](docs/HANDOFF.md)), and GitHub Pages showcase ([index.html](docs/index.html)) |

## Authors and contributor bios

These short bios describe documented project responsibilities rather than
unverified degrees, employment, or credentials. Profile links were checked
against the repository's GitHub contributors and collaborator records.

| Author | GitHub | Project bio |
|---|---|---|
| Menaka Gowda Ananda | [Menaka-gowda](https://github.com/Menaka-gowda) | Builds the agent and model-provider integration, MockBank fixture, report generation, and web demonstration. Her project work connects multi-step tool use with an interface for inspecting evidence. |
| Kidus Assefa | [papisho](https://github.com/papisho) | Develops the shared result contract, recon catalog, fixture criteria, and accuracy/timing evaluation. His project focus is consistent grading of observable security signals and explicit testing limits. |
| Moustafa Ghanem | [MoustafaGhanemm](https://github.com/MoustafaGhanemm) | Develops CLI orchestration, bounded failed-login defense verification, integration/fallback tests, and demo instructions. His project focus is repeatable execution and clear failure handling. |
| Justin | Profile awaiting team confirmation | Coordinates the problem framing, client-facing documentation, proposed checklist, manual evaluation baseline, and presentation materials. These are documented role responsibilities; individual deliverable completion is tracked separately. |

## What's next? Future development and open concerns

| Priority | Next step | Why it matters |
|---|---|---|
| Complete evaluation | Measure the manual baseline and compare like-for-like tasks with the automated pass; report live-model latency/cost separately. | The current readout cannot establish percentage time savings or LLM performance. |
| Broaden test coverage | Add clean fixtures, missing/ambiguous signals, alternate form markup, and adaptive prompt-injection cases. | Known vulnerable fixtures alone do not establish generalization or false-positive rates. |
| Strengthen boundaries | Review redirects and every derived request URL, enforce request/response budgets, and isolate concurrent audit state. | Entry-point checks and fixed demo assumptions are insufficient for hostile applications. |
| Improve repeatability | Pin tested model versions where available, record model/provider/run metadata, and compare repeated live and deterministic runs. | Tool selection and provider behavior can change over time. |
| Harden hosting | Add access controls, provider-key management, concurrency/cost limits, and durable per-run storage before expanding access. | Shared public demos can incur cost and have warm-instance/reset limitations. |
| Validate with reviewers | Gather human feedback on evidence clarity, severity labels, and report usefulness. | A technically correct fixture result may still be unhelpful to a reviewer. |

Real targets, real accounts, automated remediation, and money movement remain out
of scope; any proposed expansion requires a separate authorization and design
review rather than simply removing the localhost check.

## References and implementation attribution

1. Debenedetti, E., Zhang, J., Balunovic, M., Beurer-Kellner, L., Fischer, M., &
   Tramer, F. (2024). _AgentDojo: A Dynamic Environment to Evaluate Prompt Injection
   Attacks and Defenses for LLM Agents_. Advances in Neural Information Processing
   Systems, 37, Datasets and Benchmarks Track. [Proceedings][research-agentdojo];
   [arXiv:2406.13352](https://arxiv.org/abs/2406.13352).
2. OpenAI. (n.d.). _Function calling_. [Official documentation](https://developers.openai.com/api/docs/guides/function-calling).
   API reference for the tool-request/tool-result loop in `agent/agent.py`.
3. Python Software Foundation. (n.d.). _http.server - HTTP servers_.
   [Official documentation](https://docs.python.org/3/library/http.server.html).
   Reference for handler/server interfaces used in `mockbank/server.py`,
   `ui/server.py`, and HTTP test fixtures. This server stack is for the prototype,
   not a claim of production hardening.
4. OWASP Foundation. (n.d.). _HTTP Headers Cheat Sheet_.
   [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).
   Security context for interpreting browser-header signals; header presence
   alone is not exhaustive configuration validation.

Documentation links above were checked December 3, 2026. The papers and API
documents are references, not evidence that external source code was copied.
Dependencies are listed in [requirements.txt](requirements.txt) and retain their
upstream licensing. Codex/ChatGPT assisted the CLI, defense-check, test, and
documentation work; human review and tests remain necessary. If any contributor
adapted external code snippets, record their exact source and license next to
the affected code and in this list before submission; the team must confirm that
attribution history rather than infer it from imports.

[research-agentdojo]: https://papers.nips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html
[research-agentdojo-text]: https://arxiv.org/html/2406.13352v3

---

## Team Workflow

- Work on short-lived feature branches (e.g., `menaka/feature-name`) and merge via Pull Requests into `main`.
- Track sprint tasks on the [Project Kanban Board](https://github.com/users/Menaka-gowda/projects/2).
- Before final submission, use the [submission checklist](docs/submission_checklist.md)
  to verify grader access, author details, live demonstration, and the final links.
