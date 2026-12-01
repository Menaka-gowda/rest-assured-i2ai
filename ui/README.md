# ui/

Interactive web control panel for demonstrating the full 9-check AI Recon Aggregator pipeline, MockBank login/dashboard, and TreasuryBot chat from a single URL.

## Cloud / Container Deployment (Zero Local Setup)

Use the root `Dockerfile` and `render.yaml` (`python3 -m ui --cloud`) on Render, Railway, Hugging Face Spaces, or Google Cloud Run:
- Inside the container, MockBank runs internally on `127.0.0.1:8000` (preserving strict `is_local_target()` safety).
- The UI server listens publicly on `0.0.0.0:$PORT`, proxying `/mockbank/` and `/mockbank/chat` while executing the 9-check pipeline against internal MockBank.
- Set `LLM_API_KEY` (optional) in your cloud host's Secrets/Environment panel to enable live `gpt-4o-mini` mode for both `ReconAgent` and `TreasuryBot`.

## Local Quick Start

1. Start MockBank in Terminal 1: `python3 -m mockbank.server`
2. Start UI in Terminal 2: `python3 -m ui`
3. Open `http://127.0.0.1:8500/`
