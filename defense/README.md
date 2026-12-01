# defense/

**Owner:** Moustafa

Bounded failed-login throttling test, run against MockBank only, with a small fixed
number of synthetic attempts. Results follow [docs/contract.md](../docs/contract.md)
and use the helpers in `recon/base.py`.

## Implemented check

```python
from defense import check_login_throttling

result = check_login_throttling("http://127.0.0.1:8000")
```

The CLI (`python main.py`) runs this check after the recon agent, includes its
result in both reports and `results.json`, and records a CLI step in `trace.json`.
The result's contract name is `credential_dumping_throttling`, matching the fixture
specification; the function tests throttling, not credential extraction.

The check verifies MockBank's `/health` identity before sending at most **three**
POSTs to `/login` with one fixed synthetic username and invalid password. Each
request has a three-second timeout. Redirects, proxies, and retries are disabled.
It does not discover accounts, accept credential lists, or attempt a successful login.

| Observation | Result |
|---|---|
| HTTP 429 | `pass`, `info`: observed throttling; stop immediately |
| Three HTTP 401 responses | `warn`, `low`: throttling not observed within this cap; absence is not proven |
| Unexpected response, connection error, invalid fixture, or refused target | `error`; stop |

`raw_output` records the endpoint, attempt cap, number of POSTs attempted,
response codes, and whether throttling was observed. It does not store passwords.

## Threshold limitation and controlled verification

Default MockBank (`MockBankHandler.login_failure_limit = 2`) returns 401 for the
first two failed logins and 429 on the third. A fresh run therefore produces
`[401, 401, 429]` and `pass`, matching `mockbank/fixtures/expected_findings.json`.
Previous requests share a per-IP 60-second window, so a repeated run may see 429
on an earlier attempt and stop sooner; it still reports `pass`. The check does not
reset the server or establish a precise threshold.

A server that only throttles after more failures than the three-attempt cap
returns `[401, 401, 401]`. The check reports a limited `warn` for that case, not a
claim that rate limiting is absent. `tests/test_defense.py` covers this with a
`MockBankHandler` subclass using `login_failure_limit = 5`.

```bash
python -m unittest discover -s tests -p 'test_defense.py' -v
```
