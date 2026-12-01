# ui/

Interactive localhost web control panel for demonstrating the full 9-check AI Recon Aggregator pipeline without external dependencies.

## Quick Start

1. Start MockBank in Terminal 1:
   ```bash
   python3 -m mockbank.server
   ```
2. Start the Interactive Control Panel in Terminal 2:
   ```bash
   python3 -m ui
   ```
3. Open `http://127.0.0.1:8500/` in your browser to run the 9-check audit, inspect the step-by-step `Thought -> Action -> Observation` agent trace, view the generated Executive HTML Report, or jump to MockBank's login portal and TreasuryBot chat.

*(Pass `--target http://127.0.0.1:8001 --port 8500` if port `8000` is occupied on your machine.)*
