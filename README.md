# AI Recon Aggregator

A grad class project. An AI agent picks and runs safe, read-only recon checks
against MockBank, a tiny test web app running on your own machine, and then
writes a one-page report of what it found.

## Safety rules

- **Localhost only.** The only target is MockBank on `http://127.0.0.1:8000`
  (or `localhost`). Every check must refuse any other target.
- **No real organizations.** Never point anything at a real website, company or service.
- **No real credentials.** Synthetic usernames and fake data only. Never commit secrets.
- **No client details.** This repo is public. Refer only to "the client". No names.
- **Read-only.** Checks observe. The one exception is a small, bounded
  failed-login test against MockBank (see `defense/`).
- Things that can't be tested on localhost (real TLS, real geo/VPN/Tor routing)
  are reported as `simulated` or `not_tested`, never `pass`.

## Setup

Needs Python 3.10 or newer.

```bash
python -m venv .venv
```

Activate it (Windows PowerShell: `.venv\Scripts\Activate.ps1`; macOS/Linux: `source .venv/bin/activate`), then:

```bash
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in values locally (`.env` is gitignored):

```bash
cp .env.example .env
```

Run the tests:

```bash
python -m unittest discover -s tests -v
```

## Run the local workflow

From the repository root, start MockBank in one terminal:

```bash
python -m mockbank.server
```

In another terminal, with the same Python environment active:

```bash
python main.py
```

Or launch the **Interactive Localhost Control Panel** to run the 9-check audit, inspect the live agent trace, and view reports in your browser (`http://127.0.0.1:8500/`):

```bash
python -m ui
```

Hosted static project & executive report showcase (GitHub Pages):  
👉 https://menaka-gowda.github.io/rest-assured-i2ai/

The CLI checks MockBank's health, runs the current agent and bounded login defense
check, and saves `results.json`,
`trace.json`, `sample_report.md`, and `sample_report.html` in the gitignored
`outputs/` folder. Each run replaces these filenames. To choose a different
local target or output folder:

```bash
python main.py --target http://127.0.0.1:8000 --output-dir outputs/demo
```

`--target` defaults to the exported `MOCKBANK_URL` environment variable, or
`http://127.0.0.1:8000`. The CLI itself does not read `.env` for the target, but the
agent does read `LLM_API_KEY` or `OPENAI_API_KEY` from the environment or a local
`.env`. If a key is present, `python main.py` makes live model calls.
Use `python main.py --help` for options. External targets are rejected.

Use `python main.py --no-llm` to force deterministic local checks without model
API calls, regardless of any configured key. This is the recommended mode for
repeatable demos: it runs all 8 allowlisted recon checks plus the bounded login
defense check (9 checks total). The full demo guide and expected results are in
[tests/demo_status.md](tests/demo_status.md), and the accuracy/timing benchmark
readout is in [docs/acceptance_readout.md](docs/acceptance_readout.md).

The defense check sends at most three fixed synthetic failed logins. Fresh
MockBank returns `401, 401, 429` (it locks out on the third failed login), which
the check reports as `pass`. Only a server that throttles later than the
three-attempt cap yields a limited `warn`. See `defense/README.md`.

The updated agent supports LLM tool calling when model credentials are configured,
and a deterministic mode otherwise. The CLI prints the actual mode returned by
the agent, including any fallback. Report observations are generated from the
check results; retain `results.json` as supporting evidence.

Exit code `0` means execution completed, including expected `fail`/`warn`
security findings. Code `1` indicates a preflight, execution, check, or output
error; code `2` indicates invalid CLI arguments.

## Folder ownership

| Path | Owner | Purpose |
|---|---|---|
| `recon/` | Kidus | Read-only recon checks + shared helpers (`base.py`) |
| `defense/` | Moustafa | Bounded MockBank-only failed-login test |
| `agent/` | Menaka | LLM tool-calling agent |
| `report/` | Menaka | One-page report generation |
| `mockbank/` | Menaka | Tiny local test app |
| `ui/` | Menaka | Interactive localhost web control panel (`http://127.0.0.1:8500/`) |
| `tests/` | Moustafa | Tests and demo status |
| `docs/` | Justin (Kidus signs off technical criteria) | Documentation, contract, checklist |
| `main.py` | Moustafa | Local CLI entry point: agent execution and report/trace output |

The result format every check must return is in [docs/contract.md](docs/contract.md).

## Team workflow

- One branch per person (e.g. `kidus/recon-headers`). Don't push straight to `main`.
- Small pull requests: one feature or fix each, so reviews are quick.
- After each work session, post a short update in the group chat: what you did,
  what's next, anything blocking you.
