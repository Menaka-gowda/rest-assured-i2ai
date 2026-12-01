# AI Recon Aggregator (`rest-assured-i2ai`)

An agentic AI red-team reconnaissance and defense verification tool targeting a safe, localhost-only financial portal fixture (**MockBank**). An allowlisted LLM agent selects and runs non-destructive security checks, executes a bounded failed-login defense check, captures a step-by-step reasoning trace, and generates Markdown & HTML executive reports that explicitly separate verifiable **observations** from analytical **inferences**.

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
Current suite: **69 / 69 tests passing** (`test_agent.py`, `test_cli.py`, `test_contract.py`, `test_defense.py`, `test_fixtures.py`, `test_mockbank.py`, `test_recon_checks.py`, `test_report.py`, `test_smoke.py`, `test_ui.py`).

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

---

## Team Workflow

- Work on short-lived feature branches (e.g., `menaka/feature-name`) and merge via Pull Requests into `main`.
- Track sprint tasks on the [Project Kanban Board](https://github.com/users/Menaka-gowda/projects/2).
