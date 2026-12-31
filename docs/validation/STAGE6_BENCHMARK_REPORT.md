# TraceLens Stage 6 — Real-World Accuracy & Competitive Benchmark Report

- **Generated (UTC):** `2026-12-31T05:55:59.574523+00:00`
- **Python / Platform:** `3.14.4` / `Linux-7.0.0-56-generic-x86_64-with-glibc2.43`
- **Dataset Size:** `18` cases across categories A–M
- **Independent Validation:** `valid=True` (`checked=18`, errors=0)

## 1. Overall Metrics (All Applicable Cases)

| Tool | Applicable | TP | FP | FN | TN | Precision | Recall | F1 | Actionable Yield | Evidence Completeness | Mean Runtime (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **TraceLens** | 18/18 | 12 | 0 | 0 | 6 | 1.0000 | 1.0000 | 1.0000 | 12 | 79.63% | 1.516 |
| **CrossHair (`diffbehavior`)** | 15/18 | 5 | 0 | 5 | 5 | 1.0000 | 0.5000 | 0.6667 | 5 | 20.74% | 0.697 |

## 2. Matched-Set Primary Metric (Actionable Bug Discovery Yield at Matched Precision)

- **Shared Applicable Cases:** `15`
- **TraceLens Yield / Precision:** `10` / `1.0000`
- **CrossHair Yield / Precision:** `5` / `1.0000`
- **Relative Yield Improvement:** `100.0%`
- **50% Target Met:** `True` — Target met (100.0% >= 50.0% at precision 1.00).

## 3. Per-Case Outcomes

| Case | TraceLens Status | TraceLens Witness | CrossHair Status |
|---|---|---|---|
| `S6-01` | `regression` | `{'x': 0}` | `equivalent` |
| `S6-02` | `regression` | `{'x': 0}` | `regression` |
| `S6-03` | `regression` | `{'a': 1, 'b': 0}` | `regression` |
| `S6-04` | `regression` | `{'x': -1}` | `regression` |
| `S6-05` | `unknown` | `None` | `equivalent` |
| `S6-06` | `unknown` | `None` | `equivalent` |
| `S6-07` | `regression` | `{'x': None}` | `equivalent` |
| `S6-08` | `regression` | `{'price': 100}` | `regression` |
| `S6-09` | `regression` | `{'x': 0}` | `regression` |
| `S6-10` | `regression` | `{'n': 0}` | `equivalent` |
| `S6-11` | `regression` | `{'x': 1}` | `equivalent` |
| `S6-12` | `regression` | `{'x': None}` | `equivalent` |
| `S6-13` | `unknown` | `None` | `timeout` |
| `S6-14` | `unsupported` | `None` | `equivalent` |
| `S6-15` | `unsupported` | `None` | `unsupported` |
| `S6-OF-01` | `regression` | `{'is_vip': False, 'total_cents': 5000}` | `unsupported` |
| `S6-OF-02` | `regression` | `{'base_level': -100, 'override': None}` | `unsupported` |
| `S6-OF-03` | `equivalent` | `None` | `unsupported` |
