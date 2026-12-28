# TraceLens-Platform v3 — Public Reproducible Benchmark Report (`BENCHMARK_V3.md`)

All numbers in this report are emitted directly from the executable benchmark run recorded in `docs/validation/artifacts_v3/benchmark_v3.json` (`benchmark_schema_version=3.0.0`, `platform_version=0.1.0`).

## 1. Environment & Reproduction Commands

- **Generated (UTC)**: `2026-12-28T05:06:04.305784+00:00`
- **Python**: `3.14.4`
- **Platform**: `Linux-7.0.0-48-generic-x86_64-with-glibc2.43`
- **OSS Mode**: requested=`auto`, effective=`cloned_github`
- **Controlled Lab (`OrderFlow`)**: `/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab` (available=`True`, git_clean_preserved=`True`)

```bash
# Full auto benchmark (shallow-clones 5 OSS repos when online; falls back to local snapshots if offline)
/home/parshv-chandaria/Documents/TraceLens-Platform/.venv/bin/python benchmarks/run_benchmark.py \
  --out-json docs/validation/artifacts_v3/benchmark_v3.json \
  --out-md docs/validation/BENCHMARK_V3.md \
  --oss-mode auto

# Offline deterministic mode
/home/parshv-chandaria/Documents/TraceLens-Platform/.venv/bin/python benchmarks/run_benchmark.py \
  --out-json docs/validation/artifacts_v3/benchmark_v3.json \
  --out-md docs/validation/BENCHMARK_V3.md \
  --oss-mode local
```

## 2. Cross-Cohort 8-Metric Summary

| Cohort | Witness Replay Rate | Synth Test Validity | Unsupported / Inconclusive | Bisect Accuracy | Runtime (s) | Peak Memory (KB) | Security / Leaks | Reproducible | Classification (TP/FP/FN/P/R) |
|---|---:|---:|---:|---:|---:|---:|---|---|---|
| **Cohort 1 — Controlled Ground Truth** | 11/11 (100.0%) | 3/3 (100.0%) | 0+0/14 (0.0%) | 2/2 (100.0%) | 31.89 | 41732.0 | pass=True, leaks=0 | True | TP=12 FP=0 FN=0 P=1.00 R=1.00 |
| **Cohort 2 — Independent OSS (`cloned_github`)** | 0/0 (N/A) | N/A (AST-only) | 29+0/30 (96.7%) | N/A (no GT) | 196.88 | 39671.5 | pass=True, leaks=0 | True | `null` (no manufactured GT) |
| **Cohort 3 — Unverified Intent (`cloned_github`)** | 0/0 (N/A) | N/A (AST-only) | 36+0/40 (90.0%) | N/A (no GT) | 169.11 | 24405.7 | pass=True, leaks=0 | True | `null` (no manufactured GT) |

## 3. Cohort 1 — Controlled Ground-Truth Fixtures

- **Classification Metrics**: `TP=12`, `FP=0`, `FN=0`, `TN=7`, `Precision=1.0000`, `Recall=1.0000` across `19` ground-truth cases.
- **Capsule Integrity & Replay**: `integrity_ok=True`, `tamper_rejected=True`, `witnesses_confirmed=3/3`.
- **C1 Predictive Impact**: top ranked=`critical_fn`, ranked_correctly=`True`.
- **C2 Behavioural Drift**: clean_prob=`0.0`, injected_prob=`1.0` (`['uncaught_exceptions', 'duration_ms', 'peak_memory_kb', 'type_observations']`).
- **C3 Flaky-Test Detection**: runs=`4`, flaky_detected=`True`, deterministic_FP=`False`.
- **C4 Dependency Intelligence**: deps=`2`, unused_or_missing=`[]`.

### 3.1 `OrderFlow` (`TraceLens-RealWorld-Lab`) Verification

- **Bisect**: `src/orderflow/pricing.py::is_free_shipping_eligible` -> `cc0e8a497f94139713c367333ed9262fa6099620` (`steps=3`, `exact_match=True`).
- **Mutation (`e13df8d..b67987f`)**: `total=12`, `killed=9`, `survived=3`, `synthesized=3`, `verified_killers=3`.

| Commit Pair | Expected Positive | Predicted Positive | Classifications |
|---|---|---|---|
| `7d311d0..0d5dac8` (`c1_c2_tests_metadata`) | `False` | `False` | none |
| `0d5dac8..ddbae58` (`c2_c3_equiv_refactor`) | `False` | `False` | compute_tier_discount_pct:EQUIVALENT_REFACTOR |
| `ddbae58..d4556ec` (`c3_c4_bulk_bonus_reg`) | `True` | `True` | bulk_bonus_points:SILENT_BUG_DETECTED |
| `d4556ec..cc0e8a4` (`c4_c5_shipping_reg`) | `True` | `True` | is_free_shipping_eligible:SILENT_BUG_DETECTED |
| `cc0e8a4..67bfa90` (`c5_c6_reorder_none_reg`) | `True` | `True` | effective_reorder_level:SILENT_BUG_DETECTED |
| `67bfa90..edcdadb` (`c6_c7_margin_zerodiv_reg`) | `True` | `True` | is_high_margin_unit:SILENT_BUG_DETECTED |
| `edcdadb..e13df8d` (`c7_c8_corrective_fix`) | `True` | `True` | effective_reorder_level:SILENT_BUG_DETECTED, bulk_bonus_points:SILENT_BUG_DETECTED, is_high_margin_unit:SILENT_BUG_DETECTED |

## 4. Cohort 2 — Independently Maintained Public Repositories (No Ground Truth)

- **Rationale**: `No manufactured ground truth for independently maintained public repositories; only soundness and invariant metrics are reported.`
- **Uncorroborated `confirmed_regression` in AST-only mode**: `0` (invariant: must be `0`).
- **Equivalent Proofs (`EQUIVALENT` / `cfg-normalized`)**: `1`.

| Repository | Source Mode | Head SHA | Range | Runtime (s) | Nodes / Edges | Verdicts | Equivalent Proofs | Confirmed Reg. | Unresolved / Unsupported | Reproducible |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `pallets/markupsafe` | `cloned_github` | `4e11127` | `HEAD~5..HEAD` | 6.80 | 177 / 261 | 1 | 0 | 0 | 0 / 1 | `True` |
| `pallets/itsdangerous` | `cloned_github` | `672971d` | `HEAD~5..HEAD` | 5.70 | 216 / 230 | 2 | 0 | 0 | 0 / 2 | `True` |
| `pytest-dev/pluggy` | `cloned_github` | `0484f3b` | `HEAD~5..HEAD` | 6.66 | 554 / 712 | 0 | 0 | 0 | 0 / 0 | `True` |
| `pallets/click` | `cloned_github` | `fb0a8e1` | `HEAD~5..HEAD` | 21.09 | 1908 / 2415 | 12 | 1 | 0 | 0 / 11 | `True` |
| `bottlepy/bottle` | `cloned_github` | `a78cff6` | `HEAD~5..HEAD` | 56.05 | 1141 / 1820 | 15 | 0 | 0 | 0 / 15 | `True` |

## 5. Cohort 3 — Naturally Occurring Changes with Unverified Intent (No Ground Truth)

- **Rationale**: `Naturally occurring changes without verified intent contracts; zero fabricated TP/FP/FN labels.`
- **Unverified Intent Outcomes**: `{"DIFFERENT_INTENT_UNKNOWN": 0, "unresolved_behavioural_difference": 0, "INCONCLUSIVE": 36, "UNSUPPORTED": 36, "UNKNOWN": 0}`

| Repository | Range | Runtime (s) | Verdicts | `confirmed_regression` | `unresolved_behavioural_difference` | `unknown_unsupported` | Intent Assessments | Reproducible |
|---|---|---:|---:|---:|---:|---:|---|---|
| `pallets/markupsafe` | `HEAD~20..HEAD` | 10.14 | 1 | 0 | 0 | 1 | `{"INCONCLUSIVE": 1}` | `True` |
| `pallets/itsdangerous` | `HEAD~20..HEAD` | 6.01 | 2 | 0 | 0 | 2 | `{"INCONCLUSIVE": 2}` | `True` |
| `pytest-dev/pluggy` | `HEAD~12..HEAD~5` | 9.21 | 4 | 0 | 0 | 4 | `{"INCONCLUSIVE": 4}` | `True` |
| `pallets/click` | `HEAD~12..HEAD~5` | 22.08 | 30 | 0 | 0 | 26 | `{"INCONCLUSIVE": 26}` | `True` |
| `bottlepy/bottle` | `HEAD~8..HEAD~5` | 36.01 | 3 | 0 | 0 | 3 | `{"INCONCLUSIVE": 3}` | `True` |

## 6. Honest Limitations, Unsupported Cases & Inconclusive Outcomes

- **Unsupported / Inconclusive Rates**: Cohort 1 reported `0` unsupported and `0` unknown items out of `14`; Cohort 2 reported `29` unsupported and `0` unknown items out of `30` (96.7%); Cohort 3 reported `36` unsupported and `0` unknown items out of `40` (90.0%).
- **AST-Only Constraint in Cohorts 2 & 3**: `allow_execution=False` deliberately disables runtime tracing, mutation testing, and test synthesis (`synthesized_test_validity_rate.rate = null`). Any uncorroborated semantic difference in Cohort 3 is surfaced honestly as `DIFFERENT_INTENT_UNKNOWN` / `unresolved_behavioural_difference` rather than falsely escalated to `confirmed_regression`.
- **Memory Measurement Scope**: `peak_memory_kb` uses Python `tracemalloc` across Cohort 1 ground-truth fixtures and Cohort 2/3 non-monolith repositories (`markupsafe`, `itsdangerous`, `pluggy`), while pausing `tracemalloc` allocation hooks during full-tree monolithic passes (`OrderFlow` 104-file `tiers/`, `click`, `bottle`) so AST parsing latency is measured without instrumentation distortion.
- **Dynamic Python Constructs**: Callables using `*args`/`**kwargs`, `async`/`await`, dynamic `getattr`, or unmodelled external libraries remain honestly `UNSUPPORTED` / `INCONCLUSIVE`.
