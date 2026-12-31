# TraceLens Stage 6B — External Ground-Truth Benchmark & Fair Comparative Evaluation

**Date:** 2026-12-31  
**Baseline Commit:** `675180109b76fafe281f6c2da719be613970d489`  
**Artifact Directory:** `docs/validation/artifacts_stage6b/`  
**Dataset:** 24 independently verified external OSS commits (`bottlepy/bottle`, `pallets/click`, `pallets/itsdangerous`, `pallets/markupsafe`, `pytest-dev/pluggy`)  

---

## 1. Benchmark Design & Audit Controls

Stage 6B was built to eliminate every methodological weakness identified in `docs/validation/STAGE6_INDEPENDENT_AUDIT.md`:

1. **100% External Ground Truth (Zero Self-Authored Cases):** Every case is a real historical commit from an independently maintained OSS repository. Ground truth was established by executing an independent reproducer in isolated Git worktrees on both `parent_sha` and `fix_sha` (`ground_truth_verification.json`: `all_verified=true`, `24/24`).
2. **Train/Validation/Held-Out Split Discipline:**
   - `development`: 8 cases (5 `confirmed_regression`, 3 `equivalent`)
   - `validation`: 8 cases (5 `confirmed_regression`, 3 `equivalent`)
   - `held_out`: 8 cases (5 `confirmed_regression`, 3 `equivalent`)
   - Production improvements were diagnosed **only** from `development` failures (`OSS-01`, `OSS-02`, `OSS-05`, `OSS-11`). `held_out` was never inspected prior to the final run.
3. **Strict Information Isolation:** Every adapter receives only `Stage6BCase.adapter_view()` (`repo_name`, `base_rev`, `head_rev`, `target_file`, `target_func`, `module_name`, `test_file`, `is_method`) — never `ground_truth`, `ground_truth_evidence`, or `reproducer_code`.
4. **Equalized Evidence-Completeness Scoring:** Core evidence completeness is scored over **6 universal fields** (`concrete_input`, `before_observation`, `after_observation`, `execution_path`, `explanation`, `reproduction_instructions`). TraceLens-specific intelligence (`relevant_callers`, `applicable_contract`, `intent_classification`) is tracked separately so comparators are not penalized for out-of-scope features.
5. **Preserved Stage 6 Artifacts:** `benchmarks/stage6/`, `docs/validation/STAGE6_BENCHMARK_REPORT.md`, `docs/validation/artifacts_stage6/stage6_results.json`, and `docs/validation/STAGE6_INDEPENDENT_AUDIT.md` remain untouched.

---

## 2. Overall Results (All 24 External OSS Cases)

| Tool | Version | Applicable | TP | FP | FN | TN | Precision | Recall | F1 | Actionable Yield | Reproducer Validity | Core Evidence (0-1) | Mean Runtime (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **TraceLens** | `0.1.0` | 24 / 24 | 6 | 1 | 9 | 8 | 0.8571 | 0.4000 | **0.5455** | **6** | 1.0000 | **0.5417** | 47.8285 |
| **AppMap** | `4.0.0` | 24 / 24 | 1 | 2 | 14 | 7 | 0.3333 | 0.0667 | 0.1111 | 0 | N/A | 0.3056 | 4.0151 |
| **CrossHair** | `0.0.104` | 11 / 24 | 0 | 0 | 5 | 6 | 1.0000 | 0.0000 | 0.0000 | 0 | N/A | 0.1667 | 1.0940 |
| **Pynguin** | `0.48.0` | 24 / 24 | 0 | 0 | 15 | 9 | 1.0000 | 0.0000 | 0.0000 | 0 | N/A | 0.0694 | 12.3561 |

*Excluded Comparator:* **RegressQ** (no public PyPI package, CLI, or local API available).

---

## 3. Per-Split Breakdown

| Split | Tool | Applicable | TP / FP / FN / TN | Precision | Recall | F1 | Yield | Core Evidence |
|---|---|---:|---|---:|---:|---:|---:|---:|
| `development` | **TraceLens** | 8 / 8 | 2 / 0 / 3 / 3 | 1.0000 | 0.4000 | 0.5714 | 2 | 0.5417 |
| `development` | AppMap | 8 / 8 | 0 / 1 / 5 / 2 | 0.0000 | 0.0000 | 0.0000 | 0 | 0.2917 |
| `development` | CrossHair | 4 / 8 | 0 / 0 / 3 / 1 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.1667 |
| `development` | Pynguin | 8 / 8 | 0 / 0 / 5 / 3 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.0208 |
| `validation` | **TraceLens** | 8 / 8 | 3 / 1 / 2 / 2 | 0.7500 | 0.6000 | 0.6667 | 3 | 0.6667 |
| `validation` | AppMap | 8 / 8 | 1 / 0 / 4 / 3 | 1.0000 | 0.2000 | 0.3333 | 0 | 0.3333 |
| `validation` | CrossHair | 5 / 8 | 0 / 0 / 2 / 3 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.1667 |
| `validation` | Pynguin | 8 / 8 | 0 / 0 / 5 / 3 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.1250 |
| `held_out` | **TraceLens** | 8 / 8 | 1 / 0 / 4 / 3 | 1.0000 | 0.2000 | 0.3333 | 1 | 0.4167 |
| `held_out` | AppMap | 8 / 8 | 0 / 1 / 5 / 2 | 0.0000 | 0.0000 | 0.0000 | 0 | 0.2917 |
| `held_out` | CrossHair | 2 / 8 | 0 / 0 / 0 / 2 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.1667 |
| `held_out` | Pynguin | 8 / 8 | 0 / 0 / 5 / 3 | 1.0000 | 0.0000 | 0.0000 | 0 | 0.0625 |

---

## 4. Matched Pairwise Comparisons (Shared Applicable Cases Only)

- **TraceLens vs CrossHair (11 shared top-level callable cases):**
  - TraceLens: `F1 = 0.8000`, `Actionable Yield = 4`
  - CrossHair: `F1 = 0.0000`, `Actionable Yield = 0`
- **TraceLens vs AppMap (24 shared cases):**
  - TraceLens: `F1 = 0.5455`, `Actionable Yield = 6`
  - AppMap: `F1 = 0.1111`, `Actionable Yield = 0`
- **TraceLens vs Pynguin (24 shared cases):**
  - TraceLens: `F1 = 0.5455`, `Actionable Yield = 6`
  - Pynguin: `F1 = 0.0000`, `Actionable Yield = 0`

---

## 5. Honest Failure Analysis & Remaining Limitations

1. **TraceLens Recall on Real OSS Commits (`6 / 15 = 40%`, `F1 = 0.5455`):**
   - **Development-split improvements:** On the initial `development` baseline, TraceLens scored `0/5` TP (`F1 = 0.0`) because `effect_rules.py` blocked `getattr` and `http.client.responses.copy` at module import time, and `fix_validator.py` did not execute changed commit tests when class constructors required arguments. Refining `getattr` to `UNRESOLVED_DYNAMIC`, exempting read-only `http.client.responses` / `http.HTTPStatus`, and adding `test_diff_validator.py` raised TraceLens to `6/15` TP (`F1 = 0.5455`, `Actionable Yield = 6`).
   - **Why 9 positive OSS cases remained `FN`:**
     - `OSS-05`, `OSS-11`, `OSS-12`, `OSS-04`, `OSS-08`, `OSS-14`, `OSS-23`: Either `fix_validator.py`'s 15s sandboxed pytest timeout expired on larger test files, or `intent_analyzer` extracted multiple changed functions in the commit and selected a sibling symbol or lacked `test_specs` matching the pytest test runner inside Bubblewrap.
     - `OSS-10` (`markupsafe`): Commit `7add29c77b` modified `escape()` without touching `tests/`, and generic input exploration (`0, 1, -1, '', ...`) did not synthesize a custom `StrProxy` with `__class__ = str` and `__html__()`.
     - `OSS-09` (`itsdangerous`): Required a crafted base64-encoded timestamp token exceeding year `9999`.
2. **Diagnostic Note on `OSS-16` (`FP = 1` on `validation`):**
   - `bottle@b1bd8bbeaf` ("Formatting and cleanup") also altered the `DeprecationWarning` text inside `bottle.depr(...)`. TraceLens Tier 2 differential replay detected the real return-value difference (`'Warning: Use of feature or API...'` vs `'Use of feature or API deprecated since...'`), which the Stage 6B adapter scored as `predicted_positive=True`. This demonstrates that Tier 2 detects real string/message changes, while also highlighting that non-bug-fix commits with intentional message edits require intent filtering at the adapter layer.
3. **Runtime Overhead:** TraceLens averaged `47.8s` per OSS case (mainly full-file AST/CFG/propagation on ~4,500-LOC `bottle.py`), compared to `1.1s`–`12.4s` for CrossHair, AppMap, and Pynguin.
4. **External Validity Notice:** All validation metrics and scripts were authored and executed in-repo; they are reproducible via `docs/validation/artifacts_stage6b/stage6b_results.json` and `raw_runs/`, but do not constitute a third-party external audit.
