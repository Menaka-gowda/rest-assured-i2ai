# Final submission readiness

Reviewed December 3, 2026. This checklist excludes poster design. It records
evidence and unresolved items; it does not assert that a submission or private
handoff has been completed.

## 1. README report

| Required item | Current evidence / action |
|---|---|
| Concept visual and business relevance | Added a Mermaid workflow and a problem/value section to the root README. Intended benefits are separated from measured results. |
| Author list, profile links, and bios | Added responsibility-based bios and verified GitHub profiles for Menaka, Kidus, and Moustafa. **Pending:** Justin's profile/full preferred name, and team review of all bios. |
| Narrow scope | Added included checks, authorized fixture, explicit exclusions, and interpretation limits. |
| Concise technical details | Added a component table connecting the agent, tools, defense, schema, runners, outputs, and evaluation. Existing setup/deployment instructions remain. |
| What's next? | Added evaluation, clean fixtures, request boundaries, repeatability, hosting, and reviewer-feedback priorities. |
| Responsible AI | Added privacy/provider data handling, human review, misuse boundaries, disclosure of fallback, evidence limits, and evaluation accountability. |
| Recent research and references | Added AgentDojo (NeurIPS 2024), a project connection, and official API/Python/OWASP references. This is research grounding, not a claim of a benchmark replication or an unverified account of when the team first read it. |
| All seven technical requirements | The user supplied the exact seven requirements. The README now maps each to implementation/evidence: workflow, pretrained model, eight custom tools with model-facing docstrings, reusable skill/template, evaluation, simulated-data protection/quality, and a controlled live guardrail comparison. Review the comparison's prompt-only and small-sample limitations; this is not a claim of general guardrail effectiveness. |

The reusable skill is [mockbank-audit](../skills/mockbank-audit/SKILL.md), with a
[handoff template](../skills/mockbank-audit/assets/audit-handoff-template.md).
The [guardrail comparison](evaluation/guardrail_comparison.md) contains a measured
live first-decision prompt ablation, not a fabricated result or a production
executor with its checks disabled. Eight model requests completed; baseline
proposed one out-of-scope call and guarded proposed none across four fixed cases.

## 2. Runnable code and live presentation

- Code entry points: [CLI](../main.py), [agent](../agent/agent.py), and
  [web panel](../ui/server.py).
- Reproducible local mode: start `python3 -m mockbank.server --no-llm`, then run
  `python3 main.py --no-llm --output-dir outputs/final-local`.
- For live agent selection: use a configured provider and omit the CLI
  `--no-llm` flag, or choose **Auto** in the web panel. The run must actually
  report `llm:...`; `deterministic_fallback (...)` is not successful live model
  execution. Tool counts can vary with model selection.
- For one essential code concept, show `ReconAgent.execute_tool`: the tool name
  is checked against the allowlist, the requested host is checked, and a Python
  function returns a structured result. See the existing code demo asset if used.
- **Pending:** rehearse the version to be presented, inspect the trace/report,
  and retain a clearly labeled saved-run fallback. A video does not replace the
  requirement to run the code live.
- **Pending attribution check:** each contributor confirms whether any external
  snippets were adapted. If so, add the exact source/license next to the code
  and to the README reference list. API documentation citations alone do not
  establish that all borrowed code is attributed.

## 3. Hosted app and agentic behavior

The README links the hosted panel(s), static showcase, and deployment instructions.
Use the actual interactive panel as the app submission, not only the static
showcase. The demo login is `admin@commercial.bank` / `demo2026`.

**Before submitting:**

1. Open the chosen public panel in a private/logged-out browser window.
2. Confirm no deployment-account login is required. Include any app passcode or
   test login in the submission.
3. Run an audit and inspect the actual mode and trace. Where live agentic
   execution is demonstrated, show more than a single chatbot answer: tool
   requests, observations, and subsequent actions must be visible.
4. Warm the hosted service before presenting and keep the local workflow ready.
5. Confirm that a key is configured on the chosen host if a live model run is
   required; a key saved on a developer laptop does not configure the host.

## 4. Project board and grader access

The README's board link is
[Menaka-gowda project 2](https://github.com/users/Menaka-gowda/projects/2).
A logged-out request returned 404 during the review; this may mean a private
board or an incorrect URL. The current CLI credential also lacks the
`read:project` scope, so board contents and history were not verified.

**Board owner action:** confirm the correct URL; ensure faculty and TAs can open
it; check To do / In progress / Done columns, real task owners, and dates/history.
Prepare a short, factual explanation of how the team used it. Do not backdate
cards or invent semester activity to satisfy the rubric.

Confirm repository and board access for Prof. Chung, Chris Oueis, and assigned
TA **Xiaobin Shen** (the A-M surname group, confirmed by Moustafa). A public
repository supports anonymous reading, but does not make a separate private
project board accessible. **Pending:** verify the graders' required access.
No invitations were sent by this review.

## 5. Final content checks and submission

- Review public text, screenshots, traces, and reports for client identity and
  real data. Only synthetic/de-identified material belongs in public artifacts.
- Confirm the manual baseline with Justin. The checked-in
  [acceptance readout](acceptance_readout.md) still marks it TBD; do not claim
  a measured percentage time saving before it exists.
- Human-review the documentation branch, resolve the pending author details,
  and merge through the team's PR process. Local edits are not yet published.
- Make one submission per team through the course submission form. Include:

  ```text
  GitHub repository: https://github.com/Menaka-gowda/rest-assured-i2ai
  Runnable code: https://github.com/Menaka-gowda/rest-assured-i2ai/blob/main/main.py
  Hosted interactive app: [paste the verified chosen panel URL]
  Demo login: admin@commercial.bank / demo2026
  Project board: [paste the verified accessible board URL]
  ```

The supplied assignment states **Thursday, December 3, 2026 at 5 p.m.** as the
deadline; December 4 at 5 p.m. is the late-submission cutoff. Confirm the course
site's displayed timezone. No course submission has been made by this review.
