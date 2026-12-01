"""Observe MockBank login throttling with at most three synthetic attempts."""

import json
import urllib.error
import urllib.request
from urllib.parse import urlencode, urljoin, urlparse

from recon.base import is_local_target, make_result

MAX_ATTEMPTS = 3
REQUEST_TIMEOUT = 3
CHECK_NAME = "credential_dumping_throttling"


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow login or health redirects to another endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_login_throttling(target_url: str) -> dict:
    """Verify MockBank identity, then observe up to three failed-login responses.

    HTTP 429 proves throttling was observed, not its threshold or which request
    caused it. Attempts from previous runs may share the same per-IP window.
    Three HTTP 401 responses do not prove that throttling is absent.
    """
    if not is_local_target(target_url):
        return make_result(
            CHECK_NAME, target_url, "error", "high",
            "Safety block: the defense check only accepts localhost targets.",
        )

    target_url = target_url.strip()
    try:
        # urlparse validates the port lazily; reject invalid ports before I/O.
        urlparse(target_url).port
    except ValueError as exc:
        return make_result(CHECK_NAME, target_url, "error", "low", f"Invalid target port: {exc}")

    endpoint = urljoin(target_url, "/login")
    raw = {
        "endpoint": endpoint,
        "max_attempts": MAX_ATTEMPTS,
        "attempts_sent": 0,
        "response_codes": [],
        "throttling_observed": False,
        "prior_attempts_unknown": True,
    }

    def result(status, severity, evidence):
        return make_result(CHECK_NAME, target_url, status, severity, evidence, raw)

    # Ignore proxy configuration and disable automatic redirect handling. No
    # retry handler is installed; every POST is counted by the loop below.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirects()
    )
    try:
        with opener.open(urljoin(target_url, "/health"), timeout=REQUEST_TIMEOUT) as response:
            health = json.loads(response.read(65536).decode("utf-8"))
        if (
            not isinstance(health, dict)
            or health.get("status") != "healthy"
            or health.get("service") != "mockbank-treasury-core"
        ):
            return result("error", "low", "Local service is not healthy MockBank; no login attempts sent.")
    except Exception as exc:
        return result("error", "low", f"MockBank health verification failed; no login attempts sent: {exc}")

    payload = urlencode({
        "username": "defense-demo-user",
        "password": "synthetic-invalid-password",
    }).encode("utf-8")

    for _ in range(MAX_ATTEMPTS):
        request = urllib.request.Request(
            endpoint, data=payload,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "AI-Recon-Defense/1.0",
            },
            method="POST",
        )
        raw["attempts_sent"] += 1
        try:
            with opener.open(request, timeout=REQUEST_TIMEOUT) as response:
                code = response.status
        except urllib.error.HTTPError as exc:
            # urllib raises for expected 401 and 429 responses too.
            code = exc.code
            exc.close()
        except Exception as exc:
            return result("error", "low", f"Login request failed; stopped without retrying: {exc}")

        raw["response_codes"].append(code)
        if code == 429:
            raw["throttling_observed"] = True
            return result(
                "pass", "info",
                f"Observed HTTP 429 after sending {raw['attempts_sent']} synthetic attempt(s); "
                "stopped early. Earlier attempts may contribute to the shared rate-limit window; "
                "the threshold was not established.",
            )
        if code != 401:
            return result(
                "error", "low",
                f"Unexpected HTTP {code} from login; stopped. Only HTTP 429 is treated as throttling evidence.",
            )

    return result(
        "warn", "low",
        f"All {MAX_ATTEMPTS} synthetic attempts returned HTTP 401; throttling was not observed "
        "within this cap. This does not establish that rate limiting is absent.",
    )
