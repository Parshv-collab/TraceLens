# TraceLens Stage 6 — Real-World Accuracy & Competitive Benchmark Report

- **Generated (UTC):** `2026-12-31T06:13:04.946302+00:00`
- **Python / Platform:** `3.14.4` / `Linux-7.0.0-56-generic-x86_64-with-glibc2.43`
- **Dataset Size:** `18` cases across categories A–M
- **Independent Validation:** `valid=True` (`checked=18`, errors=0)

## 1. Overall Metrics (All Applicable Cases per Tool)

| Tool | Applicable | TP | FP | FN | TN | Precision | Recall | F1 | Actionable Yield | Evidence Completeness | Mean Runtime (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **TraceLens (`0.1.0`)** | 18/18 | 12 | 0 | 0 | 6 | 1.0000 | 1.0000 | 1.0000 | 12 | 79.63% | 1.504 |
| **AppMap (`4.0.0`)** | 5/18 | 0 | 0 | 3 | 2 | 1.0000 | 0.0000 | 0.0000 | 0 | 22.22% | 0.280 |
| **CrossHair (`diffbehavior`)** | 15/18 | 5 | 0 | 5 | 5 | 1.0000 | 0.5000 | 0.6667 | 5 | 20.74% | 0.679 |
| **Pynguin (`0.48.0`)** | 18/18 | 4 | 0 | 8 | 6 | 1.0000 | 0.3333 | 0.5000 | 4 | 17.28% | 3.457 |

## 2. Matched-Set Primary Comparisons (Actionable Yield at Matched Precision)

### vs AppMap (`4.0.0`)
- **Shared Applicable Cases:** `5`
- **TraceLens Yield / Precision:** `3` / `1.0000`
- **Comparator Yield / Precision:** `0` / `1.0000`
- **Relative Yield Improvement:** `None%` (`target_50pct_met=False`) — Comparator actionable yield is 0; relative percentage ratio is undefined.

### vs CrossHair (`diffbehavior`)
- **Shared Applicable Cases:** `15`
- **TraceLens Yield / Precision:** `10` / `1.0000`
- **Comparator Yield / Precision:** `5` / `1.0000`
- **Relative Yield Improvement:** `100.0%` (`target_50pct_met=True`) — Target met (100.0% >= 50.0% at precision 1.00).

### vs Pynguin (`0.48.0`)
- **Shared Applicable Cases:** `18`
- **TraceLens Yield / Precision:** `12` / `1.0000`
- **Comparator Yield / Precision:** `4` / `1.0000`
- **Relative Yield Improvement:** `200.0%` (`target_50pct_met=True`) — Target met (200.0% >= 50.0% at precision 1.00).

## 3. Per-Case Outcomes

| Case | TraceLens | AppMap | CrossHair | Pynguin |
|---|---|---|---|---|
| `S6-01` | `regression` | `unsupported` | `equivalent` | `equivalent` |
| `S6-02` | `regression` | `unsupported` | `regression` | `regression` |
| `S6-03` | `regression` | `unsupported` | `regression` | `equivalent` |
| `S6-04` | `regression` | `unsupported` | `regression` | `equivalent` |
| `S6-05` | `unknown` | `unsupported` | `equivalent` | `equivalent` |
| `S6-06` | `unknown` | `equivalent` | `equivalent` | `equivalent` |
| `S6-07` | `regression` | `unsupported` | `equivalent` | `equivalent` |
| `S6-08` | `regression` | `equivalent` | `regression` | `equivalent` |
| `S6-09` | `regression` | `unsupported` | `regression` | `equivalent` |
| `S6-10` | `regression` | `unsupported` | `equivalent` | `regression` |
| `S6-11` | `regression` | `unsupported` | `equivalent` | `regression` |
| `S6-12` | `regression` | `unsupported` | `equivalent` | `equivalent` |
| `S6-13` | `unknown` | `unsupported` | `timeout` | `equivalent` |
| `S6-14` | `unsupported` | `unsupported` | `equivalent` | `equivalent` |
| `S6-15` | `unsupported` | `unsupported` | `unsupported` | `unsupported` |
| `S6-OF-01` | `regression` | `equivalent` | `unsupported` | `timeout` |
| `S6-OF-02` | `regression` | `equivalent` | `unsupported` | `regression` |
| `S6-OF-03` | `equivalent` | `equivalent` | `unsupported` | `equivalent` |
