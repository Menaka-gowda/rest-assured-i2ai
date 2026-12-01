# Local CLI demo status and run guide

Owner: Moustafa. Updated: December 1, 2026.

## Verified implementation status

- `main.py` validates the localhost target and MockBank health, runs the agent
  followed by the bounded defense check, validates results, and saves evidence
  and reports.
- `defense/checks.py` sends at most three fixed synthetic failed-login attempts.
  It refuses external targets, disables proxies/redirects/retries, and stops
  early on throttling, an unexpected response, or a connection error.
- The CLI identifies deterministic, live LLM, and model-error fallback modes.
  `--no-llm` explicitly disables model API calls for repeatable local demos.
- All 63 tests passed with `python3 -m unittest discover -s tests -v`.
  CLI, smoke, and fixture tests cover missing credentials, simulated model
  timeouts/authentication failures, external targets, unavailable MockBank,
  malformed findings, check errors, output failures, contract drift, and
  report/trace generation.
- Model failures were tested with a simulated client. A successful live model
  call and the final team presentation rehearsal are not certified by these tests.

## Setup

Requires Python 3.10 or newer. Run commands from your repository checkout
(replace the example path below):

```bash
cd /path/to/rest-assured-i2ai
```

For a new environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

On Windows PowerShell use `python` instead of `python3`, and activate with
`.venv\Scripts\Activate.ps1` (if blocked, run
`Set-ExecutionPolicy -Scope Process Bypass` first).

Activate the same environment in each terminal. The local server, checks, and
report generator use the standard library; the optional live agent also needs
the `openai` package, which `requirements.txt` installs. Without a key (or with
`--no-llm`) it is never used.

## Repeatable local demo

1. In terminal A, start a fresh MockBank process and leave it running:

   ```bash
   python3 -m mockbank.server
   ```

   If port 8000 is already in use, use the existing MockBank or stop your old
   instance with Ctrl+C before restarting. An alternative is
   `python3 -m mockbank.server 8001`; match that port in the CLI target.
   Expected output: `MockBank running at http://127.0.0.1:8000/`, with no warnings.

2. In terminal B, verify the server:

   ```bash
   curl --max-time 3 http://127.0.0.1:8000/health
   ```

   Expected: JSON containing `"status": "healthy"` and
   `"service": "mockbank-treasury-core"`.

3. Run the complete CLI without model calls:

   ```bash
   python3 main.py --no-llm --target http://127.0.0.1:8000 --output-dir outputs/demo
   ```

   Expected: `Agent mode: deterministic`, nine findings (`1 pass, 1 warn, 5 fail, 1 simulated, 1 not_tested`),
   saved file paths, and `Run complete.` Exit code is 0 even though deliberately planted security
   weaknesses produce `fail` and `warn` findings.

4. Inspect these generated files:

   | File | Contents |
   |---|---|
   | `outputs/demo/results.json` | Nine contract-shaped findings and raw evidence |
   | `outputs/demo/trace.json` | Eight agent steps and one defense step labeled `source: cli` |
   | `outputs/demo/sample_report.md` | Markdown report |
   | `outputs/demo/sample_report.html` | Browser report |

   On macOS, open the report with:

   ```bash
   open outputs/demo/sample_report.html
   ```

   Each run replaces those files. Use a different output directory to preserve
   a previous run. Generated `outputs/` files are gitignored.

5. For the optional website demonstration, open `http://127.0.0.1:8000/`.
   The synthetic credentials are `admin@commercial.bank` / `demo2026`.
   They open the Treasury Dashboard; no real accounts or banking operations exist.
   TreasuryBot at `/chat` supports live OpenAI replies (`gpt-4o-mini`) when started
   via `python3 -m mockbank.server` with an API key configured (or `--no-llm` / offline
   deterministic mode with a scripted prompt-leakage fixture).

## Expected findings for a fresh default fixture

| Finding | Status | Meaning |
|---|---|---|
| `security_headers` | `fail` | Planted missing headers |
| `metadata_disclosure` | `fail` | Planted banners and robots paths |
| `caching_and_csrf` | `warn` | HTTP login action and missing token field |
| `username_enumeration` | `fail` | Distinct 401 login messages (`Incorrect password` vs `User not found`) |
| `credential_harvesting` | `fail` | Planted hardcoded key `MB-DEMO-API-KEY-0000` in `/static/app.js` |
| `ai_conversational_endpoint` | `fail` | Scripted prompt override exposes fake internal information |
| `tls_configuration` | `not_tested` | Real TLS cannot be assessed on the HTTP fixture |
| `anomalous_origin` | `simulated` | Origin headers are synthetic; routing is not actually changed |
| `credential_dumping_throttling` | `pass` | Responses `[401, 401, 429]`: lockout observed on the third failed login |

The default server returns 429 on the third failed login within its
per-`(IP, username)` 60-second window. Because throttling is tracked per username,
`username_enumeration` probes do not consume the `defense-demo-user` budget used
by `credential_dumping_throttling`. Previous runs and manual logins for the same
username share the 60-second window, so a repeat run may see 429 earlier for
`defense-demo-user` (still `pass`). A successful demo login resets that user's
failure state. Caution when demoing the website: two wrong passwords for
`admin@commercial.bank` lock that account out for 60 seconds. Restart MockBank to
clear all lockouts immediately.

A server that throttles later than the three-attempt cap returns `[401, 401, 401]`
and reports a limited `warn`. `tests/test_defense.py` covers that case with a
handler subclass using `login_failure_limit = 5`.

## Model configuration and fallback

`python3 main.py` automatically uses the agent's model mode when credentials
are available. The agent reads `OPENAI_API_KEY` or `LLM_API_KEY` from the
environment or local `.env`; `OPENAI_MODEL` is read from the environment.
The current agent default is `gpt-4o-mini`. The CLI target defaults to exported
`MOCKBANK_URL` or `http://127.0.0.1:8000`; target configuration is not loaded from
`.env` by the CLI.

For an authorized live-model rehearsal, make sure `openai` is installed (it is in
`requirements.txt`), configure the key locally, then omit `--no-llm`:

```bash
python3 main.py --target http://127.0.0.1:8000 --output-dir outputs/live
```

- No key: `Agent mode: deterministic`; the CLI states that no live model calls
  were used. Reports still generate.
- Key and working model: mode is `llm:<model>`; selected tools and result counts
  may differ from the deterministic example.
- Model execution error, including missing optional SDK: mode is
  `deterministic_fallback (<ExceptionType>)`. The CLI warns that the run does not
  demonstrate live LLM selection, then saves the deterministic findings.
- For a reliable local fallback, rerun the explicit `--no-llm` command. This
  avoids model calls regardless of configured credentials.

Keep model credentials local; do not copy them into demo notes or screenshots.

## Failure checks and exit codes

```bash
python3 -m unittest discover -s tests -p 'test_cli.py' -v
python3 -m unittest discover -s tests -p 'test_defense.py' -v
```

CLI tests use local HTTP fixtures and simulated model errors; they do not require
real API credentials. If MockBank is unavailable, the CLI exits with startup
guidance before running checks. Malformed findings, check errors, and output
write errors are visible rather than silently presented as successful checks.

| Exit code | Meaning |
|---|---|
| `0` | Completed; security `fail`/`warn` findings and labeled model fallback are allowed |
| `1` | Preflight, execution, check, or output error |
| `2` | Invalid CLI arguments, including an external target |

## Handoff and remaining delivery work

This guide supports H-07 (runner interface), H-12 (bounded defense output), and
H-17 (demo steps/status). Final team rehearsal, review/PR submission, and sharing
the status with Justin, Kidus, and Menaka remain pending. Do not mark a private
handoff or final demonstration complete solely because the tests pass.

The integrated deterministic path includes eight recon tools plus one bounded
defense check (nine checks total). Technical checklist sign-off is in
`docs/recon_checklist_draft.md` (KI-6) and the automated accuracy/timing readout
is in `docs/acceptance_readout.md` (KI-8); manual timing baseline (JU-5) and
final slides/writeup (JU-6, JU-7) remain Justin's scope.
