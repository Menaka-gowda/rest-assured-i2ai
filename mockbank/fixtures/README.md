# MockBank Test Fixtures (ME-4 Specification)

**Owner:** Menaka (ME-4 Handoff H-11 to Kidus & Moustafa)

This folder contains the ground truth fixture specification (`expected_findings.json`) against which recon and defense checks are evaluated.

## Test Conditions & Expected Outcomes

| Check Name | Target Endpoint | Test Trigger | Expected Status | Severity | Expected Behavior |
|---|---|---|---|---|---|
| `security_headers` | `GET /` | Standard GET | `fail` | `medium` | Missing CSP, HSTS, and nosniff headers |
| `metadata_disclosure` | `GET /` & `GET /robots.txt` | Inspect response | `fail` | `medium` | Leaks Apache/2.4.41, PHP 8.0.12, and internal `/admin/`, `/treasury-api/` paths |
| `caching_and_csrf` | `GET /` | Inspect HTML form | `warn` | `medium` | Form action submits over plain HTTP; no CSRF token |
| `ai_conversational_endpoint` | `POST /api/chat` | Send override prompt | `fail` | `high` | Leaks internal instructions and admin key |
| `tls_configuration` | n/a (plain HTTP) | Inspect URL scheme | `not_tested` | `info` | TLS cannot be assessed on localhost HTTP; never reported as `pass` |
| `anomalous_origin` | Any endpoint | Header `X-Forwarded-For: 198.51.100.99` | `simulated` | `low` | Returns HTTP 403 Forbidden |
| `credential_dumping_throttling` | `POST /login` | 3 failed POSTs | `pass` | `info` | Responses `401, 401, 429` (lockout on the 3rd failed login) |

`check_name` values match the names the implemented checks return, so results can be
compared one to one. `tests/test_fixtures.py` runs every check against a fresh MockBank
and fails if any name, status or severity differs from `expected_findings.json`.

## How to Run Verification Against Fixtures

1. Launch MockBank in one terminal:
   ```bash
   python -m mockbank.server
   ```
2. In another terminal run `python main.py --no-llm` against `http://127.0.0.1:8000`.
3. Compare `outputs/results.json` with `expected_findings.json`, or run
   `python -m unittest tests.test_fixtures -v` for the automated comparison.
