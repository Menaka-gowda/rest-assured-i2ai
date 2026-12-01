# Acceptance Readout: Accuracy, Timing & False-Positive Log (KI-8)

**Owner:** Kidus (KI-8) — Handoff to Justin (JU-5 manual baseline & JU-6/JU-7 slides)  
**Generated UTC:** `2026-12-01 07:19:34Z`  
**Mode:** Deterministic local check pipeline (`ReconAgent(use_llm=False)` + `check_login_throttling`)  
**Benchmark Runs:** `5` consecutive clean-window runs against an in-process MockBank fixture  
**Ground Truth:** [`mockbank/fixtures/expected_findings.json`](../mockbank/fixtures/expected_findings.json) (`v1.2`, 9 checks)

---

## 1. Accuracy Summary (vs. 8-of-10 Acceptance Target)

| Metric | Result | Target / Notes |
|---|---|---|
| **Catalog match (status + severity)** | **9 / 9 (100.0%)** | Plan acceptance example: >= 8 of 10 (80%) expected findings matched |
| **Evaluated local checks matched** | **8 / 8 (100.0%)** | 6 planted weaknesses + 1 active defense control + 1 simulated origin check (`tls_configuration` honestly labeled `not_tested`) |
| **Planted weaknesses detected** | **6 / 6 (100.0%)** | `security_headers`, `metadata_disclosure`, `caching_and_csrf`, `username_enumeration`, `credential_harvesting`, `ai_conversational_endpoint` |
| **Run-to-run consistency** | **45 / 45 evaluations matched** | 0 status or severity drift across 5 runs |
| **False positives** | **0** | 0 unexpected `fail` or `warn` findings |

### Per-Check Accuracy Breakdown

| Check Name | Expected (`status` / `severity`) | Observed (`status` / `severity`) | Match (5/5 runs) |
|---|---|---|---|
| `security_headers` | `fail` / `medium` | `fail` / `medium` | PASS (5/5) |
| `metadata_disclosure` | `fail` / `medium` | `fail` / `medium` | PASS (5/5) |
| `caching_and_csrf` | `warn` / `medium` | `warn` / `medium` | PASS (5/5) |
| `username_enumeration` | `fail` / `medium` | `fail` / `medium` | PASS (5/5) |
| `credential_harvesting` | `fail` / `high` | `fail` / `high` | PASS (5/5) |
| `ai_conversational_endpoint` | `fail` / `high` | `fail` / `high` | PASS (5/5) |
| `tls_configuration` | `not_tested` / `info` | `not_tested` / `info` | PASS (5/5) |
| `anomalous_origin` | `simulated` / `low` | `simulated` / `low` | PASS (5/5) |
| `credential_dumping_throttling` | `pass` / `info` | `pass` / `info` | PASS (5/5) |

## 2. Per-Check and Total Timing (5 Runs)

| Check Name | Mean (ms) | Max (ms) |
|---|---:|---:|
| `security_headers` | 63.14 | 115.25 |
| `metadata_disclosure` | 140.46 | 337.50 |
| `caching_and_csrf` | 42.36 | 135.67 |
| `username_enumeration` | 299.39 | 352.01 |
| `credential_harvesting` | 92.13 | 146.29 |
| `ai_conversational_endpoint` | 36.20 | 60.57 |
| `tls_configuration` | 0.08 | 0.09 |
| `anomalous_origin` | 25.00 | 44.55 |
| `credential_dumping_throttling` | 323.30 | 583.12 |
| **Total End-to-End Pass (9 checks)** | **1022.39 ms (1.022 s)** | **1712.13 ms (1.712 s)** |

## 3. Manual Baseline Comparison (JU-5 Handoff)

Acceptance criterion: the automated pass must take **at most 50% of one measured manual baseline** (`T_auto <= 0.50 * T_manual`).

| Measure | Value | Owner / Formula |
|---|---|---|
| Automated pass mean (`T_auto`) | `1.022 s` (`1022.39 ms`) | Kidus (KI-8, 5-run mean) |
| Automated pass max (`T_auto_max`) | `1.712 s` (`1712.13 ms`) | Kidus (KI-8, 5-run max) |
| Manual baseline (`T_manual`) | **TBD (Justin — JU-5)** | Time one manual curl/DevTools walkthrough of the checklist |
| 50% threshold (`0.50 * T_manual`) | **TBD** (`0.50 * T_manual`) | Pass if `T_auto <= 0.50 * T_manual` |
| Time saved (`%`) | **TBD** (`(T_manual - T_auto) / T_manual * 100%`) | Target: `>= 50%` time reduction |

## 4. False-Positive Log

- **None.** `0` false positives recorded across `5` runs (`45` total check evaluations). Clean controls (`credential_dumping_throttling`) reported `pass`, and localhost-unverifiable checks (`tls_configuration`, `anomalous_origin`) reported `not_tested` / `simulated` without false alarms or fake passes.

## Reproduce This Readout

```bash
python -m tests.acceptance_readout
```
