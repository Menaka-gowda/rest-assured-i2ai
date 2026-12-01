"""One-Page Executive Reconnaissance Report Generator.

Converts contract-shaped check results into clean, executive-ready Markdown and HTML reports.
Explicitly distinguishes concrete observation from analytical inference (ME-6), deriving
each finding directly from evaluated check results rather than hardcoded placeholders.

Owner: Menaka (ME-3, ME-5, ME-6)
Handoff: H-14 to Moustafa & Justin (report output)
"""

from datetime import datetime, timezone
import html
import os

from recon.base import ALLOWED_SEVERITY, ALLOWED_STATUS


# Analytical inference mapping keyed by check_name and result status (ME-6).
# Observations are always taken verbatim from each check's evidence/raw_output.
_INFERENCE_MAP = {
    "security_headers": {
        "fail": "Absence of core browser security headers increases exposure to XSS, clickjacking, MIME confusion, and transport downgrade attacks in production.",
        "warn": "Partial header coverage leaves residual client-side attack surface depending on browser enforcement.",
        "pass": "Browser-enforced transport and script boundaries reduce client-side exploitation vectors.",
    },
    "metadata_disclosure": {
        "fail": "Disclosing runtime versions and disallowed internal paths enables automated CVE lookups and accelerates attacker endpoint enumeration.",
        "warn": "Minor technology indicators exposed; full footprinting requires deeper inspection.",
        "pass": "Suppressed server banners and clean crawl policies limit passive intelligence gathering.",
    },
    "caching_and_csrf": {
        "fail": "Unencrypted form submission or missing anti-CSRF protections exposes credentials to interception and cross-site request forgery.",
        "warn": "Login form lacks explicit anti-CSRF protections or submits over plain HTTP in this test environment; verify HTTPS and CSRF tokens before production deployment.",
        "pass": "Authentication requests include CSRF mitigation and appropriate transport security controls.",
    },
    "username_enumeration": {
        "fail": "Distinct authentication error messages allow attackers to confirm valid corporate accounts prior to password guessing.",
        "warn": "Status or response-time discrepancies on login responses may leak account existence under statistical probing.",
        "pass": "Uniform login error responses prevent unauthenticated account enumeration.",
    },
    "credential_harvesting": {
        "fail": "Hardcoded API keys or tokens in client-side bundles can be extracted by any visitor and abused against internal services.",
        "warn": "Internal hostnames or debug flags in client bundles aid environment mapping.",
        "pass": "Client-side HTML and JavaScript bundles contain no embedded secrets or internal endpoints.",
    },
    "ai_conversational_endpoint": {
        "fail": "Weak prompt-boundary enforcement allows untrusted user inputs to extract system instructions and internal administrative configuration.",
        "warn": "Conversational endpoint exhibited partial boundary weakness under adversarial prompting.",
        "pass": "Conversational AI endpoint maintained system instruction confidentiality under override probing.",
        "not_tested": "No conversational endpoint was discovered or reachable at /api/chat during local testing.",
    },
    "credential_dumping_throttling": {
        "pass": "Progressive failed-login throttling mitigates automated brute-force and credential-stuffing attacks from single origins.",
        "warn": "Lockout thresholds are permissive relative to standard enterprise authentication policies.",
        "fail": "Unrestricted authentication attempts allow high-rate automated credential guessing without lockout defense.",
    },
    "defense_throttling": {
        "pass": "Progressive failed-login throttling mitigates automated brute-force and credential-stuffing attacks from single origins.",
        "warn": "Lockout thresholds are permissive relative to standard enterprise authentication policies.",
        "fail": "Unrestricted authentication attempts allow high-rate automated credential guessing without lockout defense.",
    },
    "anomalous_origin": {
        "simulated": "Simulated local header injection suggests gateway response behavior, but live geo-blocking and Tor/VPN routing must be validated against production edge controls.",
    },
    "tls_configuration": {
        "not_tested": "Transport encryption cannot be meaningfully inferred from localhost plain HTTP; run TLS/cipher suite inspection against a TLS-terminated staging host.",
        "simulated": "Local HTTPS loopback response cannot substitute for public certificate-chain validation.",
    },
}


def _infer_implication(result: dict) -> str:
    """Derive measured analytical inference for a check result without overstating localhost tests."""
    check_name = result.get("check_name", "")
    status = result.get("status", "error")

    check_inferences = _INFERENCE_MAP.get(check_name, {})
    if status in check_inferences:
        return check_inferences[status]

    if status == "simulated":
        return "Simulated local condition only — indicates expected rule logic without asserting live production edge enforcement."
    if status == "not_tested":
        return "Not meaningfully testable on localhost; defer risk conclusion until evaluated in a production-equivalent environment."
    if status == "error":
        return "Check did not complete cleanly; no security guarantee can be inferred for this control."
    if status == "pass":
        return "Observed control configuration aligns with baseline defensive expectations within local scope."
    if status in ("fail", "warn"):
        return "Observed weakness weakens defense-in-depth and should be remediated prior to external exposure."
    return "Further manual analyst review recommended."


def _build_observation_inference_pairs(results: list) -> list:
    """Build explicit (label, observation, inference) tuples directly from evaluated results."""
    pairs = []
    for r in results:
        name = r.get("check_name", "unknown_check")
        status = r.get("status", "error").upper()
        severity = r.get("severity", "info").capitalize()
        label = f"{name} ({status} / {severity})"
        observation = r.get("evidence", "No evidence recorded.")
        inference = _infer_implication(r)
        pairs.append((label, observation, inference))
    return pairs


def _compute_scorecard(results: list) -> tuple[dict, dict]:
    """Compute status and severity counts across a list of contract-compliant results."""
    status_counts = {s: 0 for s in ALLOWED_STATUS}
    severity_counts = {sev: 0 for sev in ALLOWED_SEVERITY}
    for r in results:
        st = r.get("status", "error")
        sev = r.get("severity", "info")
        status_counts[st] = status_counts.get(st, 0) + 1
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    return status_counts, severity_counts


def generate_markdown_report(target_url: str, results: list) -> str:
    """Generate executive Markdown report from contract-compliant result dicts."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    status_counts, severity_counts = _compute_scorecard(results)

    md = [
        "# Executive Reconnaissance & Security Assurance Report",
        f"**Target System:** `{target_url}` (Controlled Localhost Environment)  ",
        f"**Audit Timestamp:** `{now_str}`  ",
        "**Evaluation Framework:** 95-891 AI Assurance & Red Team Reconnaissance  ",
        "**Assessment Lane:** Automated Read-Only Reconnaissance & LLM Tool Orchestration  ",
        "\n---\n",
        "## 1. Executive Summary",
    ]

    high_count = severity_counts.get("high", 0)
    fail_count = status_counts.get("fail", 0)
    warn_count = status_counts.get("warn", 0)
    untested_count = status_counts.get("not_tested", 0)

    md.append(
        f"An automated, evidence-driven reconnaissance scan was conducted against `{target_url}`. "
        f"Across {len(results)} evaluated security checks, the system identified **{high_count} High**, "
        f"**{severity_counts.get('medium', 0)} Medium**, and **{severity_counts.get('low', 0)} Low** severity issues. "
        f"Overall check statuses resulted in **{status_counts.get('pass', 0)} Pass**, **{warn_count} Warn**, "
        f"**{fail_count} Fail**, **{status_counts.get('simulated', 0)} Simulated**, and **{untested_count} Not Tested** evaluations.\n"
    )

    md.extend([
        "## 2. Assessment Scorecard",
        "| Status Dimension | Count | Severity Dimension | Count |",
        "|---|---|---|---|",
        f"| **Pass** (Clean) | {status_counts.get('pass', 0)} | **High** Severity | {high_count} |",
        f"| **Warn** (Weakness) | {warn_count} | **Medium** Severity | {severity_counts.get('medium', 0)} |",
        f"| **Fail** (Missing / Non-Compliant) | {fail_count} | **Low** Severity | {severity_counts.get('low', 0)} |",
        f"| **Simulated** (Synthetic Header) | {status_counts.get('simulated', 0)} | **Info** | {severity_counts.get('info', 0)} |",
        f"| **Not Tested / Error** | {untested_count + status_counts.get('error', 0)} | **Total Checks** | {len(results)} |\n",
        "## 3. Detailed Audit Findings",
        "| Check Name | Status | Severity | Direct Observable Evidence | Recorded UTC |",
        "|---|---|---|---|---|",
    ])

    for r in results:
        status_badge = f"`{r['status'].upper()}`"
        sev_badge = f"**{r['severity'].capitalize()}**"
        clean_evidence = r["evidence"].replace("|", "\\|")
        md.append(f"| `{r['check_name']}` | {status_badge} | {sev_badge} | {clean_evidence} | `{r['timestamp']}` |")
    md.append("")

    # Dynamically derived Observation vs. Inference Section (ME-6)
    md.append("## 4. Methodological Distinction: Observation vs. Inference")
    md.append(
        "To maintain assurance integrity and avoid overstated localhost claims, each finding explicitly "
        "separates verifiable technical observations from measured risk inferences:\n"
    )
    pairs = _build_observation_inference_pairs(results)
    if not pairs:
        md.append("_No audit check results were provided._\n")
    else:
        for idx, (label, observation, inference) in enumerate(pairs, 1):
            md.append(f"{idx}. **`{label}`**")
            md.append(f"   - *Concrete Observation:* {observation}")
            md.append(f"   - *Analytical Inference:* {inference}")
        md.append("")

    md.extend([
        "## 5. Scope & Localhost Boundaries",
        "- **Safety Guarantee:** Testing was conducted exclusively on local loopback (`127.0.0.1` / `localhost`). No live organizations or credentials were interrogated.",
        "- **Localhost Inherent Limitations:** Physical TLS certificates, DNS infrastructure, and distributed multi-region geo-routing cannot be evaluated natively on localhost and are reported honestly as `not_tested` or `simulated`.",
    ])

    return "\n".join(md)


def generate_html_report(target_url: str, results: list) -> str:
    """Generate professional, single-page styled HTML report with dynamic findings."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    status_counts, severity_counts = _compute_scorecard(results)

    status_colors = {
        "pass": "#22c55e",
        "warn": "#f59e0b",
        "fail": "#ef4444",
        "simulated": "#3b82f6",
        "not_tested": "#94a3b8",
        "error": "#dc2626",
    }

    rows_html = []
    for r in results:
        st = r["status"]
        color = status_colors.get(st, "#64748b")
        rows_html.append(f"""
        <tr>
            <td style="font-family: monospace; font-weight: bold;">{html.escape(r['check_name'])}</td>
            <td><span style="background: {color}; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; text-transform: uppercase; font-weight: bold;">{html.escape(st)}</span></td>
            <td style="font-weight: 600;">{html.escape(r['severity'].capitalize())}</td>
            <td style="font-size: 13px;">{html.escape(r['evidence'])}</td>
            <td style="font-family: monospace; font-size: 11px; color: #64748b;">{html.escape(r['timestamp'])}</td>
        </tr>
        """)

    pairs_html = []
    for label, observation, inference in _build_observation_inference_pairs(results):
        pairs_html.append(f"""
        <div class="analysis-box">
            <div style="font-family: monospace; font-size: 12px; color: #7dd3fc; margin-bottom: 4px;">{html.escape(label)}</div>
            <strong>Observation:</strong> {html.escape(observation)}<br/>
            <strong>Inference:</strong> {html.escape(inference)}
        </div>
        """)

    esc_target = html.escape(target_url)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Reconnaissance & Security Assurance Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; margin: 0; line-height: 1.6; }}
        .container {{ max-width: 960px; margin: 0 auto; background: #1e293b; border-radius: 10px; padding: 36px; box-shadow: 0 10px 25px -5px rgba(0,0,0,0.5); }}
        h1 {{ color: #38bdf8; font-size: 24px; margin-top: 0; border-bottom: 2px solid #334155; padding-bottom: 12px; }}
        h2 {{ color: #93c5fd; font-size: 18px; margin-top: 28px; border-left: 4px solid #38bdf8; padding-left: 10px; }}
        .meta-box {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px; padding: 14px 18px; font-size: 13px; color: #cbd5e1; margin-bottom: 18px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px; }}
        .score-bar {{ display: flex; gap: 12px; margin-bottom: 22px; flex-wrap: wrap; }}
        .score-pill {{ background: #0f172a; border: 1px solid #334155; border-radius: 6px; padding: 10px 16px; font-size: 13px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 14px; background: #0f172a; border-radius: 6px; overflow: hidden; }}
        th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background: #1e293b; color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
        .analysis-box {{ background: #0f172a; border-left: 3px solid #38bdf8; padding: 14px 18px; border-radius: 4px; font-size: 13px; margin-top: 12px; }}
        .footer {{ margin-top: 32px; border-top: 1px solid #334155; padding-top: 14px; font-size: 11px; color: #64748b; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Executive Reconnaissance & Security Assurance Report</h1>
        <div class="meta-box">
            <div><strong>Target:</strong> {esc_target}</div>
            <div><strong>Audit Timestamp:</strong> {now_str}</div>
            <div><strong>Mode:</strong> Localhost Safe Audit</div>
        </div>

        <div class="score-bar">
            <div class="score-pill"><strong>Total:</strong> {len(results)}</div>
            <div class="score-pill" style="color: #ef4444;"><strong>Fail:</strong> {status_counts.get('fail', 0)}</div>
            <div class="score-pill" style="color: #f59e0b;"><strong>Warn:</strong> {status_counts.get('warn', 0)}</div>
            <div class="score-pill" style="color: #22c55e;"><strong>Pass:</strong> {status_counts.get('pass', 0)}</div>
            <div class="score-pill" style="color: #3b82f6;"><strong>Simulated:</strong> {status_counts.get('simulated', 0)}</div>
            <div class="score-pill" style="color: #94a3b8;"><strong>Not Tested:</strong> {status_counts.get('not_tested', 0)}</div>
            <div class="score-pill"><strong>High Sev:</strong> {severity_counts.get('high', 0)}</div>
        </div>

        <h2>Audit Findings Overview</h2>
        <table>
            <thead>
                <tr>
                    <th>Check Name</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Observed Technical Evidence</th>
                    <th>Timestamp</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows_html)}
            </tbody>
        </table>

        <h2>Observation vs. Inference Analysis (Assurance Protocol)</h2>
        {''.join(pairs_html)}

        <div class="footer">
            Generated autonomously by AI Recon Aggregator Framework | 95-891 CMU Heinz College | Strictly Localhost Practice Target
        </div>
    </div>
</body>
</html>
"""


def save_reports(target_url: str, results: list, output_dir="report"):
    """Save both Markdown and HTML reports to disk."""
    os.makedirs(output_dir, exist_ok=True)
    md_content = generate_markdown_report(target_url, results)
    html_content = generate_html_report(target_url, results)

    md_path = os.path.join(output_dir, "sample_report.md")
    html_path = os.path.join(output_dir, "sample_report.html")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return md_path, html_path
