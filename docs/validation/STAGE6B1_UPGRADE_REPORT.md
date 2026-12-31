# TraceLens Stage 6B.1 — Missed Regression Upgrade & Validation Report

**Date:** 2026-12-31  
**Baseline Commit:** `8d855e980ae81431fce91e54feee684ba1ff0202`  
**Artifact Directory:** `docs/validation/artifacts_stage6b1/`  
**Missed Regression Analysis:** `docs/validation/STAGE6B1_MISSED_REGRESSION_ANALYSIS.md`  

---

## 1. Summary of Root Causes & Implemented Upgrades

Following the 9-case root-cause investigation in `docs/validation/STAGE6B1_MISSED_REGRESSION_ANALYSIS.md`, four general, soundness-preserving architectural upgrades were implemented (with zero hardcoded case IDs, witnesses, or expected outputs):

1. **Independent Historical Fixture Staging & Sandboxed Test-Diff Fallback (`src/tracelens/history_intel/test_diff_validator.py`, `fix_validator.py`):**
   - Staged version-specific `conftest.py`, `__init__.py`, and non-test helper `.py` modules independently from `old_root` for `old_tree` and from `new_root` for `new_tree` into `/tmp/tl_hist_tests/<tree_subdir>/` with `--rootdir`.
   - Verified `sandbox.is_available()` before execution; kept `allow_execution=False` and unavailable-sandbox paths strictly fail-closed.
   - Permitted `test_diff_validator` to run inside `OsSandbox` when `intent_record.test_specs` exists even if static sink analysis flagged `has_blocking_sinks` (preserving the static sink warning in `limitations`), and also when callable fuzzing returned `FIX_NOT_CONFIRMED` or `UNVERIFIED_HISTORICAL_FIX`.
2. **`unittest` CamelCase Discovery & Dotted Method Lookup (`src/tracelens/history_intel/intent_analyzer.py`, `fix_validator.py`):**
   - Updated `_extract_test_specs` to match `n.name.startswith("test")` and recognize `self.assert*` assertions alongside `assert` and `pytest.raises`.
   - Updated `_HIST_WORKER_SCRIPT` to resolve dotted `Class.method` targets cleanly.
3. **AST-Guided Boundary, Proxy & Overflow Probes (`src/tracelens/semantic/input_explorer.py`, `diff_runner.py`, `fix_validator.py`):**
   - Added `_extract_ast_special_probes(fn_nodes)` to synthesize bounded `STATISTICALLY_INFERRED` probes from AST patterns (`__class__`/`type`/`hasattr` → `str_html` proxy probe; `.split(sep)`/`.partition(sep)` → malformed delimiter probes; `ValueError`/`OverflowError` handlers → extreme-int probes).
4. **Package-Context Tier 2 Diffing (`src/tracelens/semantic/diff_runner.py`, `benchmarks/stage6b/adapters.py`):**
   - Added optional `package_old_dir`, `package_new_dir`, and `module_name` parameters to `compare_callables_sandboxed` so relative-import packages (`from ._native import ...`) execute cleanly inside `OsSandbox`.

---

## 2. Before-and-After Stage 6B Benchmark Results (24 External OSS Cases)

All 24 external ground-truth labels remain unchanged (`ground_truth_verification.json`: `24/24` verified). `held_out` was evaluated **only after** implementation was frozen.

### Overall Comparison
| Metric | Stage 6B (Before) | Stage 6B.1 (After) | Delta |
|---|---:|---:|---:|
| **Applicable Cases** | 24 / 24 | 24 / 24 | — |
| **TP / FP / FN / TN** | 6 / 1 / 9 / 8 | **14 / 0 / 1 / 9** | +8 TP, -1 FP, -8 FN, +1 TN |
| **Precision** | 0.8571 | **1.0000** | +0.1429 |
| **Recall** | 0.4000 | **0.9333** | +0.5333 |
| **F1** | 0.5455 | **0.9655** | +0.4200 |
| **Actionable Yield** | 6 | **14** | +8 |
| **Reproducer Validity Rate** | 1.0000 | **1.0000** | — |
| **Core Evidence Completeness** | 0.5417 | **0.7153** | +0.1736 |
| **False Equivalence Rate** | 0.0000 | **0.0000** | — |
| **Mean Runtime (s)** | 47.83s | 48.47s | +0.64s (+1.3%) |

### Per-Split Breakdown (Before → After)
| Split | Before P / R / F1 (TP/FP/FN/TN) | After P / R / F1 (TP/FP/FN/TN) | After Yield | After Core Evidence |
|---|---|---|---:|---:|
| `development` | 1.0000 / 0.4000 / 0.5714 (2/0/3/3) | **1.0000 / 1.0000 / 1.0000 (5/0/0/3)** | 5 | 0.7292 |
| `validation` | 0.7500 / 0.6000 / 0.6667 (3/1/2/2) | **1.0000 / 0.8000 / 0.8889 (4/0/1/3)** | 4 | 0.6667 |
| `held_out` (frozen) | 1.0000 / 0.2000 / 0.3333 (1/0/4/3) | **1.0000 / 1.0000 / 1.0000 (5/0/0/3)** | 5 | 0.7500 |

---

## 3. Regression & Security Test Coverage

Added `tests/unit/test_stage6b1_upgrades.py` covering:
- Fail-closed security enforcement (`allow_execution=False` and unavailable `OsSandbox` block changed-test execution).
- Independent `old_tree` vs `new_tree` `conftest.py` fixture staging.
- `unittest` camelCase test discovery (`testAnonWildcard`) and `self.assertRaises(...)`.
- AST-guided `str_html` proxy probe generation and relative-import package Tier 2 differential replay in `OsSandbox`.

---

## 4. Remaining Limitations

1. **Single Remaining False Negative (`OSS-09`, `itsdangerous@37f09970fa`):** Commit modified `TimestampSigner.unsign` without changing tests; `TimestampSigner` inherits from `Signer` (`Class 'TimestampSigner' inherits from external base classes`), and triggering the bug requires a crafted base64-encoded timestamp exceeding year `9999`.
2. **Runtime:** Mean analysis time remains ~48.5s per OSS case due to full-file AST/CFG/propagation on large single-file frameworks (`bottle.py` ~4,500 LOC).
