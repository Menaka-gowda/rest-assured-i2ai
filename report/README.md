# report/

**Owner:** Menaka (ME-3, ME-5, ME-6)  
**Handoffs:** H-14 to Moustafa & Justin (report generator & sample report evidence)

## Overview

The `report/` package compiles contract-shaped check result dicts into clean, executive-ready Markdown and HTML summaries.

Per **ME-6**, Section 4 dynamically builds explicit **Observation vs. Inference** pairs directly from the evaluated check results—separating verifiable technical facts (`evidence`) from measured threat implications without overstating localhost tests (`simulated` / `not_tested`). All HTML fields are escaped for safe rendering.

## Usage in CLI (`main.py`)

```python
from report.generator import save_reports

results = agent_data["results"]
md_file, html_file = save_reports(target_url="http://127.0.0.1:8000", results=results, output_dir="report")
print(f"Reports saved to {md_file} and {html_file}")
```

## Generated Artifacts
- `sample_report.md`: GitHub-formatted Markdown executive summary with scorecard and Observation vs. Inference section.
- `sample_report.html`: Self-contained, responsive HTML report with live score pills and escaped findings table.
