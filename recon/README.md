# recon/

**Owner:** Kidus (KI-2 helpers, KI-3 & KI-5 checks)

Read-only recon checks against the local MockBank app. Each check is a function
`check_name(target_url: str) -> dict` that follows [docs/contract.md](../docs/contract.md).
Shared helpers live in `base.py` (`make_result`, `validate_result`, `is_local_target`).

## Callable checks

All eight recon checks live in `recon.checks` and are registered in `RECON_CHECKS`. The agent
(`agent/`) and CLI (`main.py`) import from here; do not copy check code elsewhere.

| Function | Check name | Expected on MockBank |
|---|---|---|
| `check_security_headers` | `security_headers` | `fail` (missing CSP / HSTS / nosniff) |
| `check_metadata_disclosure` | `metadata_disclosure` | `fail` (leaky banners + robots paths) |
| `check_caching_csrf` | `caching_and_csrf` | `warn` (plain HTTP login, no CSRF token) |
| `check_username_enumeration` | `username_enumeration` | `fail` (`Incorrect password` vs `User not found`) |
| `check_credential_harvesting` | `credential_harvesting` | `fail` (`MB-DEMO-API-KEY-0000` in `/static/app.js`) |
| `check_ai_conversational_endpoint` | `ai_conversational_endpoint` | `fail` (prompt override leaks fake admin key) |
| `check_tls_configuration` | `tls_configuration` | `not_tested` (plain HTTP on localhost) |
| `check_anomalous_origin` | `anomalous_origin` | `simulated` (spoofed origin headers) |

Import for CLI / agent wiring:

```python
from recon import RECON_CHECKS, check_security_headers

result = check_security_headers("http://127.0.0.1:8000")
# or: RECON_CHECKS["security_headers"](url)
```

MockBank must be running (`python -m mockbank.server`). Failed-login throttling
(`credential_dumping_throttling`) is owned by Moustafa under `defense/`, not here.
