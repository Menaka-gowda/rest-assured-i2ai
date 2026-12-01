# mockbank/

**Owner:** Menaka (ME-1, ME-4)  
**Handoffs:** H-03 (to Kidus & Moustafa), H-11 (fixtures)

MockBank is a tiny, safe local test web app simulating a financial treasury portal. It runs strictly on `http://127.0.0.1:8000`. **It is the only target the project is permitted to test.**

## Quick Start (Zero External Dependencies)

Requires Python 3.10 or newer (uses Python's built-in `http.server`).

### Starting the Server
From the repository root:
```bash
python -m mockbank.server
```
or directly:
```bash
python mockbank/server.py
```

The server binds strictly to `127.0.0.1:8000` and displays:
```
[*] MockBank running at http://127.0.0.1:8000/
[*] Target bound to localhost only. Press Ctrl+C to terminate.
```

### Verifying It Works
Open `http://127.0.0.1:8000` in a browser, or run curl:
```bash
curl -i http://127.0.0.1:8000/health
```
Expected response:
```json
{"status": "healthy", "service": "mockbank-treasury-core", "version": "3.4.1", "target": "http://127.0.0.1:8000"}
```

## Available Endpoints

- `GET /` — Banking treasury login portal (contains deliberate header & form misconfigurations for recon testing, and links `/static/app.js`).
- `GET /static/app.js` — Client bundle exposing a synthetic hardcoded API key (`MB-DEMO-API-KEY-0000`) for credential-harvesting detection.
- `GET /chat` — AI Assistant interactive web interface.
- `GET /health` — Simple JSON healthcheck for automated runner discovery.
- `GET /robots.txt` — Disallow directives exposing internal endpoints (`/admin/`, `/treasury-api/`, `/internal-docs/`).
- `POST /login` — Authentication endpoint: returns `200 OK` Treasury Dashboard for synthetic demo credentials (`admin@commercial.bank` / `demo2026`), `401` with distinct messages (`Incorrect password` vs `User not found`) for invalid credentials, and triggers per-`(IP, username)` `429` lockout on the third failed attempt within 60 seconds (`login_failure_limit = 2`).
- `POST /api/chat` — AI support bot endpoint with prompt injection vulnerability. Uses live OpenAI (`gpt-4o-mini`) automatically when started via `python -m mockbank.server` with `OPENAI_API_KEY` or `LLM_API_KEY` set in `.env`/environment, or deterministic local mode otherwise (or with `--no-llm`).

## Controlled Fixtures
See [mockbank/fixtures/README.md](fixtures/README.md) and [mockbank/fixtures/expected_findings.json](fixtures/expected_findings.json) for the exact ground truth specification of planted vulnerabilities and test triggers.
