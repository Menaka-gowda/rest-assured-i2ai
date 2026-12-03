# Audit handoff

- Run date/time: {{UTC timestamp}}
- Revision: {{commit plus any local modifications}}
- Target: {{authorized loopback URL}}
- Actual mode: {{llm:model / deterministic / deterministic_fallback}}
- Commands or UI action: {{reproduction steps}}

## Findings and evidence

| Check | Status / severity | Observed evidence | Limitation / follow-up |
|---|---|---|---|
| {{check_name}} | {{status / severity}} | {{result evidence; reference raw_output}} | {{what this result cannot establish}} |

## Artifacts

- Findings JSON: {{path}}
- Trace JSON: {{path}}
- HTML / Markdown report: {{paths}}

## Evaluation and limits

- Actual tool sequence and count: {{from trace}}
- Defense attempts/codes: {{from raw_output; earlier state if known}}
- Fixture comparison: {{expected findings versus observed}}
- Live model or fallback verification: {{actual mode and any errors}}
- Unmeasured or simulated items: {{TLS, origin, manual timing, other limits}}
- Human review and next action: {{reviewer and unresolved items}}
