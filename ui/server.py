"""Localhost Interactive Web Control Panel for AI Recon Aggregator.

Provides a browser dashboard (default http://127.0.0.1:8500) to run the 9-check
ReconAgent + Defense pipeline against a local MockBank instance, inspect the
step-by-step Thought-Action-Observation trace, and view generated reports.

Strictly localhost-only: refuses non-localhost targets via recon.base.is_local_target().
"""

import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import urllib.error
import urllib.request
from urllib.parse import urljoin

from agent.agent import ReconAgent
from defense.checks import check_login_throttling
from mockbank.server import MockBankHandler, _load_chat_api_key
from recon.base import ALLOWED_STATUS, is_local_target, validate_result
from report.generator import generate_html_report, generate_markdown_report

DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 8500
DEFAULT_TARGET_URL = "http://127.0.0.1:8000"


def _build_ui_html(default_target: str) -> str:
    """Render the self-contained single-page control panel HTML."""
    escaped_target = default_target.replace('"', "&quot;")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>AI Recon Aggregator - Interactive Control Panel</title>
    <style>
        :root {{
            --bg: #0b1120; --panel: #111827; --card: #1e293b; --border: #334155;
            --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
            --pass: #22c55e; --warn: #f59e0b; --fail: #ef4444; --sim: #3b82f6; --nt: #94a3b8;
        }}
        * {{ box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 28px 20px; line-height: 1.5; }}
        .container {{ max-width: 1080px; margin: 0 auto; }}
        .header {{ display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 20px; }}
        h1 {{ margin: 0; font-size: 22px; color: var(--accent); }}
        .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
        .links a {{ color: var(--accent); text-decoration: none; font-size: 13px; margin-left: 14px; border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; background: var(--panel); }}
        .links a:hover {{ border-color: var(--accent); }}
        .controls {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; display: flex; flex-wrap: wrap; gap: 14px; align-items: flex-end; margin-bottom: 20px; }}
        .field {{ display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 240px; }}
        label {{ font-size: 12px; color: var(--muted); font-weight: 600; }}
        input[type="text"], select {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; font-size: 14px; }}
        button {{ background: #0284c7; color: #fff; border: none; padding: 11px 20px; border-radius: 6px; font-size: 14px; font-weight: 600; cursor: pointer; }}
        button:hover {{ background: #0369a1; }}
        button:disabled {{ opacity: 0.6; cursor: wait; }}
        .btn-secondary {{ background: var(--panel); border: 1px solid var(--border); color: var(--text); }}
        .btn-secondary:hover {{ border-color: var(--accent); background: #1e293b; }}
        .status-banner {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; font-size: 13px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }}
        .score-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 22px; }}
        .score-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
        .score-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; }}
        .score-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
        .tabs {{ display: flex; gap: 8px; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }}
        .tab-btn {{ background: transparent; border: 1px solid transparent; color: var(--muted); padding: 7px 14px; border-radius: 6px; font-size: 13px; cursor: pointer; }}
        .tab-btn.active {{ background: var(--card); border-color: var(--border); color: var(--accent); }}
        .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; overflow-x: auto; }}
        .hidden {{ display: none; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
        th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
        .pill {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; color: #fff; }}
        .pill-pass {{ background: var(--pass); color: #052e16; }}
        .pill-warn {{ background: var(--warn); color: #451a03; }}
        .pill-fail {{ background: var(--fail); }}
        .pill-simulated {{ background: var(--sim); }}
        .pill-not_tested {{ background: var(--nt); color: #0f172a; }}
        .pill-error {{ background: #991b1b; }}
        .trace-item {{ background: var(--bg); border-left: 3px solid var(--accent); padding: 12px 14px; border-radius: 6px; margin-bottom: 10px; font-size: 13px; }}
        .trace-meta {{ font-family: monospace; font-size: 11px; color: var(--muted); margin-bottom: 4px; }}
        iframe {{ width: 100%; min-height: 620px; border: 1px solid var(--border); border-radius: 8px; background: #0f172a; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>AI Recon Aggregator — Live Assurance Console</h1>
                <div class="sub">Localhost-only autonomous red-team reconnaissance, bounded defense testing & report generator</div>
            </div>
            <div class="links" id="targetLinks">
                <a id="portalLink" href="/mockbank/" target="_blank" rel="noopener">MockBank Portal ↗</a>
                <a id="chatLink" href="/mockbank/chat" target="_blank" rel="noopener">TreasuryBot Chat ↗</a>
            </div>
        </div>

        <div class="controls">
            <div class="field">
                <label for="targetInput">Authorized Localhost Target</label>
                <input type="text" id="targetInput" value="{escaped_target}" />
            </div>
            <div class="field" style="max-width: 210px;">
                <label for="modeSelect">Orchestration Mode</label>
                <select id="modeSelect">
                    <option value="auto">Auto (LLM if key set, else local)</option>
                    <option value="deterministic">Deterministic (--no-llm)</option>
                </select>
            </div>
            <button id="runBtn" onclick="runAudit()">Run 9-Check Audit</button>
            <button class="btn-secondary" onclick="checkHealth()">Ping Target</button>
        </div>

        <div class="status-banner" id="statusBanner">
            <span id="statusText">Ready. Click "Run 9-Check Audit" to interrogate MockBank.</span>
            <span id="modeText" style="font-family: monospace; color: var(--accent);"></span>
        </div>

        <div class="score-grid" id="scoreGrid">
            <div class="score-card"><div class="score-label">Total Checks</div><div class="score-val" id="cntTotal">-</div></div>
            <div class="score-card"><div class="score-label">Fail</div><div class="score-val" id="cntFail" style="color: var(--fail);">-</div></div>
            <div class="score-card"><div class="score-label">Warn</div><div class="score-val" id="cntWarn" style="color: var(--warn);">-</div></div>
            <div class="score-card"><div class="score-label">Pass</div><div class="score-val" id="cntPass" style="color: var(--pass);">-</div></div>
            <div class="score-card"><div class="score-label">Simulated</div><div class="score-val" id="cntSim" style="color: var(--sim);">-</div></div>
            <div class="score-card"><div class="score-label">Not Tested</div><div class="score-val" id="cntNt" style="color: var(--nt);">-</div></div>
        </div>

        <div class="tabs">
            <button class="tab-btn active" onclick="showTab('findings', this)">Audit Findings (9 Checks)</button>
            <button class="tab-btn" onclick="showTab('trace', this)">Agent Trace</button>
            <button class="tab-btn" onclick="showTab('report', this)">Executive Report (HTML)</button>
        </div>

        <div id="tab-findings" class="panel">
            <table>
                <thead>
                    <tr><th>Check Name</th><th>Status</th><th>Severity</th><th>Observable Evidence</th><th>Timestamp</th></tr>
                </thead>
                <tbody id="findingsBody">
                    <tr><td colspan="5" style="color: var(--muted);">Run an audit to inspect findings.</td></tr>
                </tbody>
            </table>
        </div>

        <div id="tab-trace" class="panel hidden" id="traceContainer">
            <div id="traceBody" style="color: var(--muted); font-size: 13px;">Run an audit to inspect the execution trace.</div>
        </div>

        <div id="tab-report" class="panel hidden">
            <iframe id="reportFrame" title="Executive Report"></iframe>
        </div>
    </div>

    <script>
        function updateTargetLinks() {{
            const base = encodeURIComponent(document.getElementById('targetInput').value.trim());
            document.getElementById('portalLink').href = '/mockbank/?target=' + base;
            document.getElementById('chatLink').href = '/mockbank/chat?target=' + base;
        }}

        document.getElementById('targetInput').addEventListener('input', updateTargetLinks);

        function showTab(name, btn) {{
            document.querySelectorAll('.panel').forEach(p => p.classList.add('hidden'));
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.getElementById('tab-' + name).classList.remove('hidden');
            btn.classList.add('active');
        }}

        async function checkHealth() {{
            const target = document.getElementById('targetInput').value.trim();
            const statusText = document.getElementById('statusText');
            statusText.textContent = 'Checking target health...';
            try {{
                const res = await fetch('/api/health?target=' + encodeURIComponent(target));
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Healthcheck failed');
                statusText.textContent = 'Connected to healthy MockBank (' + data.service + ' v' + data.version + ') at ' + target;
            }} catch (err) {{
                statusText.textContent = 'Target check error: ' + err.message;
            }}
        }}

        async function runAudit() {{
            const btn = document.getElementById('runBtn');
            const target = document.getElementById('targetInput').value.trim();
            const modeChoice = document.getElementById('modeSelect').value;
            const statusText = document.getElementById('statusText');
            const modeText = document.getElementById('modeText');

            btn.disabled = true;
            statusText.textContent = 'Running 8 recon checks + bounded defense probe against ' + target + '...';
            modeText.textContent = '';

            try {{
                const res = await fetch('/api/run', {{
                    method: 'POST',
                    headers: {{'Content-Type': 'application/json'}},
                    body: JSON.stringify({{ target: target, no_llm: modeChoice === 'deterministic' }})
                }});
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || 'Audit failed');

                statusText.textContent = 'Audit completed cleanly in ' + data.elapsed_ms + ' ms against ' + data.target;
                modeText.textContent = 'mode: ' + data.mode;

                document.getElementById('cntTotal').textContent = data.results.length;
                document.getElementById('cntFail').textContent = data.counts.fail || 0;
                document.getElementById('cntWarn').textContent = data.counts.warn || 0;
                document.getElementById('cntPass').textContent = data.counts.pass || 0;
                document.getElementById('cntSim').textContent = data.counts.simulated || 0;
                document.getElementById('cntNt').textContent = data.counts.not_tested || 0;

                const tbody = document.getElementById('findingsBody');
                tbody.innerHTML = '';
                data.results.forEach(r => {{
                    const tr = document.createElement('tr');
                    const tdName = document.createElement('td');
                    tdName.style.fontFamily = 'monospace';
                    tdName.style.fontWeight = 'bold';
                    tdName.textContent = r.check_name;

                    const tdStatus = document.createElement('td');
                    const pill = document.createElement('span');
                    pill.className = 'pill pill-' + r.status;
                    pill.textContent = r.status;
                    tdStatus.appendChild(pill);

                    const tdSev = document.createElement('td');
                    tdSev.textContent = r.severity;

                    const tdEv = document.createElement('td');
                    tdEv.textContent = r.evidence;

                    const tdTs = document.createElement('td');
                    tdTs.style.fontFamily = 'monospace';
                    tdTs.style.fontSize = '11px';
                    tdTs.style.color = '#94a3b8';
                    tdTs.textContent = r.timestamp;

                    tr.append(tdName, tdStatus, tdSev, tdEv, tdTs);
                    tbody.appendChild(tr);
                }});

                const traceBox = document.getElementById('traceBody');
                traceBox.innerHTML = '';
                data.trace.forEach(step => {{
                    const item = document.createElement('div');
                    item.className = 'trace-item';
                    const meta = document.createElement('div');
                    meta.className = 'trace-meta';
                    meta.textContent = 'Step ' + step.step + ' | ' + step.action + (step.source ? ' [' + step.source + ']' : '') + ' | ' + step.timestamp;
                    const thought = document.createElement('div');
                    thought.textContent = step.thought || ('Action executed: ' + step.action);
                    const obs = document.createElement('div');
                    obs.style.color = '#94a3b8';
                    obs.style.marginTop = '4px';
                    obs.textContent = 'Observation: [' + step.observation.status.toUpperCase() + '] ' + step.observation.evidence;
                    item.append(meta, thought, obs);
                    traceBox.appendChild(item);
                }});

                document.getElementById('reportFrame').srcdoc = data.html_report;
            }} catch (err) {{
                statusText.textContent = 'Error: ' + err.message;
            }} finally {{
                btn.disabled = false;
            }}
        }}
    </script>
</body>
</html>
"""


def execute_local_audit(target_url: str, no_llm: bool = False) -> dict:
    """Validate localhost target, check MockBank health, run ReconAgent + defense, return UI payload."""
    import time

    if not is_local_target(target_url):
        raise ValueError(f"Refused non-localhost target: {target_url}")

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urljoin(target_url, "/health"), timeout=3) as resp:
        health = json.loads(resp.read(65536).decode("utf-8"))
    if health.get("status") != "healthy" or health.get("service") != "mockbank-treasury-core":
        raise ValueError("Target /health did not identify itself as healthy MockBank.")

    start = time.perf_counter()
    data = ReconAgent(target_url=target_url).run(use_llm=(False if no_llm else None))
    results = list(data["results"])
    defense_result = check_login_throttling(target_url)
    results.append(defense_result)
    for res in results:
        validate_result(res)

    trace = list(data["trace"])
    trace.append({
        "step": len(trace) + 1,
        "timestamp": defense_result["timestamp"],
        "source": "ui",
        "action": "call_tool: credential_dumping_throttling",
        "thought": "Verify bounded failed-login lockout defense against localhost MockBank.",
        "observation": {
            "check_name": defense_result["check_name"],
            "status": defense_result["status"],
            "severity": defense_result["severity"],
            "evidence": defense_result["evidence"],
        },
    })
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    counts = Counter(r["status"] for r in results)

    return {
        "target": target_url,
        "mode": data.get("mode", "deterministic"),
        "elapsed_ms": elapsed_ms,
        "counts": {status: counts.get(status, 0) for status in ALLOWED_STATUS},
        "results": results,
        "trace": trace,
        "markdown_report": generate_markdown_report(target_url, results),
        "html_report": generate_html_report(target_url, results),
    }


def _rewrite_mockbank_html(html: str) -> str:
    """Rewrite MockBank root paths so browser forms and links work under /mockbank/ proxy."""
    return (
        html.replace('action="/login"', 'action="/mockbank/login"')
        .replace('href="/chat"', 'href="/mockbank/chat"')
        .replace('href="/"', 'href="/mockbank/"')
        .replace('src="/static/app.js"', 'src="/mockbank/static/app.js"')
        .replace("fetch('/api/chat'", "fetch('/mockbank/api/chat'")
    )


class ControlPanelHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the interactive Assurance Control Panel and /mockbank/ proxy."""

    default_target = DEFAULT_TARGET_URL

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _proxy_mockbank(self, method: str, subpath: str, target_url: str, body: bytes | None = None, content_type: str | None = None):
        """Safely proxy UI browser requests to an authorized localhost MockBank target."""
        if not is_local_target(target_url):
            self._send_json(400, {"error": "Proxy target must be on localhost or 127.0.0.1."})
            return
        headers = {"User-Agent": "AI-Recon-UI-Proxy/1.0"}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(
            urljoin(target_url, subpath),
            data=body if method == "POST" else None,
            headers=headers,
            method=method,
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=15) as resp:
                status = resp.status
                ctype = resp.headers.get("Content-Type", "text/html; charset=utf-8")
                raw = resp.read()
        except urllib.error.HTTPError as err:
            status = err.code
            ctype = err.headers.get("Content-Type", "application/json")
            raw = err.read()
        except Exception as exc:
            self._send_json(502, {"error": f"Could not reach MockBank at {target_url}: {exc}"})
            return

        if "text/html" in ctype.lower():
            raw = _rewrite_mockbank_html(raw.decode("utf-8", errors="replace")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse

        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html = _build_ui_html(self.default_target).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/mockbank" or parsed.path.startswith("/mockbank/"):
            params = parse_qs(parsed.query)
            target = params.get("target", [self.default_target])[0].strip()
            subpath = parsed.path[len("/mockbank"):] or "/"
            self._proxy_mockbank("GET", subpath, target)
            return

        if parsed.path == "/api/health":
            params = parse_qs(parsed.query)
            target = params.get("target", [self.default_target])[0].strip()
            if not is_local_target(target):
                self._send_json(400, {"error": "Target must be on localhost or 127.0.0.1."})
                return
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(urljoin(target, "/health"), timeout=3) as resp:
                    health = json.loads(resp.read(65536).decode("utf-8"))
                self._send_json(200, health)
            except Exception as exc:
                self._send_json(502, {"error": f"Could not reach MockBank at {target}: {exc}"})
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        from urllib.parse import parse_qs, urlparse

        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw_bytes = self.rfile.read(length) if length > 0 else b""

        if parsed.path.startswith("/mockbank/"):
            params = parse_qs(parsed.query)
            target = params.get("target", [self.default_target])[0].strip()
            subpath = parsed.path[len("/mockbank"):]
            self._proxy_mockbank(
                "POST",
                subpath,
                target,
                body=raw_bytes,
                content_type=self.headers.get("Content-Type", "application/x-www-form-urlencoded"),
            )
            return

        if parsed.path != "/api/run":
            self.send_response(404)
            self.end_headers()
            return

        raw = raw_bytes.decode("utf-8") if raw_bytes else "{}"
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body."})
            return

        target = str(payload.get("target") or self.default_target).strip()
        no_llm = bool(payload.get("no_llm", False))
        try:
            audit = execute_local_audit(target, no_llm=no_llm)
            self._send_json(200, audit)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            self._send_json(502, {"error": f"Audit failed: {exc}"})

    def log_message(self, format, *args):
        pass


def run_ui_server(host: str = DEFAULT_UI_HOST, port: int = DEFAULT_UI_PORT, target_url: str = DEFAULT_TARGET_URL):
    """Start the interactive Control Panel bound strictly to localhost."""
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError(f"Safety violation: UI server must bind to localhost only, got {host}")
    if not is_local_target(target_url):
        raise ValueError(f"Safety violation: target_url must be localhost, got {target_url}")

    ControlPanelHandler.default_target = target_url
    server = ThreadingHTTPServer((host, port), ControlPanelHandler)
    print(f"[*] AI Recon Control Panel running at http://{host}:{port}/")
    print(f"[*] Configured MockBank target: {target_url}")
    print("[*] Press Ctrl+C to terminate.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Control Panel.")
        server.server_close()


def run_cloud_bundle(port: int | None = None):
    """Run internal localhost MockBank + public-facing Control Panel in one cloud container."""
    ui_port = int(port or os.environ.get("PORT", DEFAULT_UI_PORT))
    MockBankHandler.enable_live_llm = os.environ.get("MOCKBANK_NO_LLM") != "1"
    mockbank = ThreadingHTTPServer(("127.0.0.1", 8000), MockBankHandler)
    mb_thread = threading.Thread(target=mockbank.serve_forever, daemon=True)
    mb_thread.start()
    internal_target = f"http://127.0.0.1:{mockbank.server_port}"

    ControlPanelHandler.default_target = internal_target
    ui_server = ThreadingHTTPServer(("0.0.0.0", ui_port), ControlPanelHandler)
    has_key = bool(_load_chat_api_key())
    print(f"[*] Cloud Assurance Console listening on 0.0.0.0:{ui_port}")
    print(f"[*] Internal MockBank bound strictly to {internal_target} (LLM active: {has_key})")
    try:
        ui_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ui_server.server_close()
        mockbank.shutdown()
        mockbank.server_close()


def _cli():
    parser = argparse.ArgumentParser(description="Start the AI Recon Aggregator Web UI.")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", os.environ.get("UI_PORT", DEFAULT_UI_PORT))))
    parser.add_argument("--target", default=os.environ.get("MOCKBANK_URL", DEFAULT_TARGET_URL))
    parser.add_argument("--cloud", action="store_true", help="Bind public UI on 0.0.0.0:$PORT with internal localhost MockBank.")
    args = parser.parse_args()
    if args.cloud:
        run_cloud_bundle(args.port)
    else:
        run_ui_server(DEFAULT_UI_HOST, args.port, args.target)


if __name__ == "__main__":
    _cli()
