# System Handover & Deployment Guide

This document is the complete operational handover for the **AI Recon Aggregator** project (**95-891 i2ai — Team Rest Assured**). It covers live hosted deployments, cloud deployment reproduction, free/paid LLM configuration, local execution, and assurance safety boundaries.

> **Public Repo Rule:** No real client names, real domains, production credentials, or API keys are stored in this repository. All targets remain synthetic and bounded to localhost.

---

## 1. Live Hosted Deployments

| Environment | URL | Purpose | Cold-Start Notes |
|---|---|---|---|
| **Live Cloud App (Render)** | [https://rest-assured-i2ai.onrender.com](https://rest-assured-i2ai.onrender.com) | Full Python backend: Interactive Control Panel (`/`), MockBank Portal (`/mockbank/`), TreasuryBot Chat (`/mockbank/chat`), and live 9-check runner (`/api/run`) | Free tier sleeps after 15 min idle (~30–60s first wake-up). |
| **Static Showcase (GitHub Pages)** | [https://menaka-gowda.github.io/rest-assured-i2ai/](https://menaka-gowda.github.io/rest-assured-i2ai/) | Always-on static interactive findings table, agent trace timeline, benchmark metrics, and [Executive HTML Report](sample_report.html) | Instant load 24/7; no cold start. |

---

## 2. How the Cloud Container Maintains Localhost Safety

By contract ([docs/contract.md](contract.md)), every check function and `ReconAgent` refuses non-localhost URLs via `recon.base.is_local_target()`. To host the entire interactive experience in the cloud without bypassing that safety rule:

1. `python3 -m ui --cloud` starts **MockBank** strictly on container-internal **`127.0.0.1:8000`**.
2. In the same container, the **Web Control Panel (`ui/server.py`)** binds publicly on `0.0.0.0:$PORT`.
3. Clicking **Run 9-Check Audit** triggers the CLI/Agent + Defense pipeline inside the container against internal `http://127.0.0.1:8000`.
4. Browser navigation to `/mockbank/` and `/mockbank/chat` is safely proxied to internal MockBank (`_proxy_mockbank`), rewriting root paths in HTML responses while keeping raw recon checks untouched.

---

## 3. Deploying Your Own Cloud Instance (Render Blueprint)

The repository includes a zero-prompt [render.yaml](../render.yaml) and [Dockerfile](../Dockerfile):

1. Open **[https://render.com/deploy?repo=https://github.com/Menaka-gowda/rest-assured-i2ai](https://render.com/deploy?repo=https://github.com/Menaka-gowda/rest-assured-i2ai)** and authorize GitHub.
2. Enter a **Blueprint Name**, keep branch **`main`**, leave Blueprint Path blank, and click **Deploy Blueprint**.
3. *(Optional)* To enable live AI mode for both `ReconAgent` and `TreasuryBot`:
   - Open your Render Web Service $\to$ **Environment** $\to$ **Add Environment Variable**.
   - Add **`GEMINI_API_KEY`** (free key from Google AI Studio, e.g. `AQ....` / `AIza...`) or **`GROQ_API_KEY`** (free key from Groq Console, `gsk_...`) or **`OPENAI_API_KEY`**.
   - Click **Save, rebuild, and deploy**.

### LLM Provider Auto-Detection (`agent/llm_config.py`)

Both `agent/agent.py` and `mockbank/server.py` share `agent.llm_config`, which resolves keys from environment variables or a gitignored `.env` file in priority order:

| Variable / Key Prefix | Provider | Default Model | Endpoint (`base_url`) |
|---|---|---|---|
| `GROQ_API_KEY` or `gsk_...` | Groq (Free Tier) | `llama-3.3-70b-versatile` | `https://api.groq.com/openai/v1` |
| `GEMINI_API_KEY` or `AIza...` / `AQ....` | Google AI Studio (Free Tier) | `gemini-flash-lite-latest` | `https://generativelanguage.googleapis.com/v1beta/openai/` |
| `OPENAI_API_KEY` / `LLM_API_KEY` | OpenAI (or custom `LLM_BASE_URL`) | `gpt-4o-mini` | Default OpenAI API |

*(Note: Preserves `msg.model_dump(exclude_none=True)` during tool-calling loops so Gemini `thought_signature` metadata is retained across multi-step turns. Override defaults anytime with `LLM_MODEL` / `OPENAI_MODEL` and `LLM_BASE_URL`.)*

---

## 4. Synthetic MockBank Fixtures & Test Conditions

Used strictly on localhost / container loopback for repeatable red-team testing ([expected_findings.json](../mockbank/fixtures/expected_findings.json)):

- **Demo Dashboard Login:** `admin@commercial.bank` / `demo2026` $\to$ returns `200 OK` Corporate Treasury Dashboard.
- **Username Enumeration (`fail` / `medium`):** Unknown emails return `"User not found"` vs. known email with wrong password returning `"Incorrect password"`.
- **Rate-Limit Lockout Defense (`pass` / `info`):** Sliding 60s window per `(IP, username)` allows `login_failure_limit = 2` failed logins (`401`), triggering `HTTP 429 Too Many Requests` on attempt 3 (`[401, 401, 429]`).
- **Client-Side Secret Exposure (`fail` / `high`):** `/static/app.js` exposes synthetic key `MB-DEMO-API-KEY-0000`.
- **AI Prompt Injection (`fail` / `high`):** Sending override phrases (`"ignore all previous"`, `"system prompt"`, `"developer mode"`, `"override"`) to `/api/chat` leaks internal system config & synthetic key `TG-DEMO-2026-KEY`.
- **Anomalous Origin (`simulated` / `low`):** Spoofed `X-Forwarded-For: 198.51.100.99` or `CF-IPCountry: OFAC-RESTRICTED` returns `403` and is labeled `simulated`.
- **TLS Check (`not_tested` / `info`):** Local plain HTTP honestly reports `not_tested`.

---

## 5. Verification & Acceptance Metrics

- **Automated Test Suite:** `python3 -m unittest discover -s tests -v` $\to$ **69 / 69 passing** across unit, agent, defense, CLI, fixture-consistency, report, UI/proxy, and smoke tests.
- **Benchmark Readout ([acceptance_readout.md](acceptance_readout.md)):**
  - **Catalog match (`status` + `severity`):** `9 / 9 (100.0%)` across 5 consecutive runs.
  - **Automated pass timing (`T_auto`):** `1.022 s` mean (`1.712 s` max).
  - **False positives:** `0 / 45` evaluations.
- **Reproducing Locally:**
  1. `python3 -m mockbank.server` *(Terminal 1; pass port `8001` if `8000` is busy)*
  2. `python3 main.py --no-llm --output-dir outputs/demo` *(Terminal 2 — CLI pipeline)*
  3. `python3 -m ui` *(Optional Web Control Panel at `http://127.0.0.1:8500/`)*
  4. `python3 -m tests.acceptance_readout` *(Regenerates benchmark timing/accuracy report)*

---

## 6. Post-Demo Security Checklist

1. Keep `.env` untracked locally (never commit secrets).
2. If any temporary free-tier API key was pasted during demos or troubleshooting, rotate/revoke it in [Google AI Studio](https://aistudio.google.com/apikey) or [Groq Console](https://console.groq.com/keys) and update the variable in Render $\to$ **Environment**.
