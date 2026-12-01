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

Default MockBank allows five failed requests before returning 429 on the sixth.
A fresh run therefore produces `[401, 401, 401]` and a limited `warn`, not a
claim that rate limiting is broken. Previous requests share a per-IP 60-second
window, so repeated runs may observe 429 sooner. The check does not reset the
server or establish a precise threshold.

For repeatable pass-path verification, `tests/test_defense.py` subclasses
`MockBankHandler` with `login_failure_limit = 2`. This controlled fixture responds
`[401, 401, 429]`, demonstrating detection within three attempts. The default
server configuration remains unchanged. The fixture specification's `pass`
describes the six-request behavior; it is not the expected fresh three-request
check outcome.

```bash
python -m unittest discover -s tests -p 'test_defense.py' -v
```
