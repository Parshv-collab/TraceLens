# Test Coverage Report

## Measurement Method

Because `pytest-cov` / `coverage.py` is not installed in `.venv`, statement coverage was measured directly using Python's standard-library `trace.Trace` across the 28 fast/standard test files (excluding the 3 multi-minute E2E/benchmark/parity files `test_benchmark.py`, `test_cli_gui_parity.py`, and `test_end_to_end_v2.py` for tractable instrumentation runtime).

- **Instrumented Scope**: 28 test files (`275 passed`, `1` Hypothesis `DeadlineExceeded` caused solely by `trace.Trace` ~3x instrumentation overhead; passed without `trace.Trace`).
- **Overall Measured Statement Coverage**: **75.1%** (`10,765 / 14,334` statements in `src/tracelens/`).

## Notable Module Coverage (Measured)

| Module | Coverage | Hit / Total | Notes |
|---|---:|---:|---|
| `src/tracelens/logging_config.py` | 100.0% | 23 / 23 | Expanded in M5 (`test_m5_coverage_expansion.py`) |
| `src/tracelens/correlation/correlator.py` | 97.2% | 139 / 143 | |
| `src/tracelens/reporting/pdf_report.py` | 95.2% | 198 / 208 | |
| `src/tracelens/reporting/sarif.py` | 94.9% | 74 / 78 | |
| `src/tracelens/reporting/html_report.py` | 94.3% | 216 / 229 | |
| `src/tracelens/runtime/history.py` | 94.3% | 83 / 88 | |
| `src/tracelens/source/ast_diff.py` | 93.9% | 310 / 330 | |
| `src/tracelens/capsule/capsule.py` | 92.8% | 141 / 152 | |
| `src/tracelens/impact/scorer.py` | 91.7% | 483 / 527 | |
| `src/tracelens/integrations/pr_analyzer.py` | 91.4% | 181 / 198 | |
| `src/tracelens/drift/monitor.py` | 90.7% | 333 / 367 | |
| `src/tracelens/server.py` | 19.5% | 127 / 651 | Exercised in child process by `test_cli_gui_parity.py` & `test_desktop_backend.py` |
| `src/tracelens/runtime/tracer.py` | 23.5% | 120 / 510 | Child `_trace_child` runs in isolated subprocesses |

*Note*: `server.py` and `tracer.py` execute core logic inside spawned child processes, which `trace.Trace` in the parent process does not count.
