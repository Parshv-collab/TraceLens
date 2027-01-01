# TraceLens — Preliminary Stage 6C Benchmark Report (Corrected Scoring)

**Date:** 2026-12-31 (scoring corrected 2027-01-01)  
**Artifact Directory:** `docs/validation/artifacts_stage6c/`  
**Prior Milestones Preserved:** Stage 6 (`STAGE6_BENCHMARK_REPORT.md`), Stage 6B (`STAGE6B_EXTERNAL_BENCHMARK_REPORT.md`), Stage 6B.1 (`STAGE6B1_MISSED_REGRESSION_ANALYSIS.md`, `STAGE6B1_UPGRADE_REPORT.md`)

> **Status: preliminary, corrected result.** The earlier "50%+ superiority" headline was not supported. It mixed 14-case and 11-case denominators, counted AppMap test-collection errors as true positives, counted CrossHair errors/AppMap timeouts as true negatives, and credited TraceLens with unverified historical intent. The numbers below recompute the stored artifacts with the corrected rules. The dataset was also used while fixing TraceLens and is not an untouched independent holdout. Treat all relative differences as preliminary, not a superiority claim.

---

## 1. Initial TraceLens Weaknesses & Nine-Case Recovery

Initially (Stage 6B baseline `8d855e9`), TraceLens achieved **40% recall (`6/15`, `F1 = 0.5455`, `Precision = 0.8571`, `held_out F1 = 0.3333`)** on 24 external OSS commits. Root-cause diagnosis in `STAGE6B1_MISSED_REGRESSION_ANALYSIS.md` identified four architectural weaknesses:
1. `test_diff_validator.py` omitted version-specific `conftest.py` and non-test helper `.py` modules when isolating test files (`OSS-05`, `OSS-08`, `OSS-11`, `OSS-12`).
2. `fix_validator.py` blocked `test_diff_validator` inside `OsSandbox` when static analysis flagged `setattr` or `importlib.metadata.distributions` (`OSS-14`, `OSS-23`).
3. `intent_analyzer.py` ignored `unittest` camelCase `test*` methods and `self.assert*` assertions, while `fix_validator.py` failed dotted `Class.method` lookup (`OSS-04`).
4. `diff_runner.py` and `input_explorer.py` lacked package-context relative-import support and AST-guided proxy/delimiter/overflow probes (`OSS-10`).

Implementing those fixes (commit `18bf9d9`) raised Stage 6B to **Precision = `1.0000` (`14/15` recall, `F1 = 0.9655`, `held_out F1 = 1.0000`)**.

---

## 2. Additional Weaknesses Discovered & Fixed During Continuous Loop

Adversarial construct probing and Stage 6C evaluation uncovered additional general weaknesses, each fixed with targeted regression tests (`tests/unit/test_stage6b2_constructs.py`):

1. **`@property` Descriptor Evaluation Bug (`src/tracelens/semantic/diff_runner.py`):** `_resolve` evaluated `@property` getters into values and then invoked them as functions (`TypeError: ... is not callable`), masking `@property` regressions. Added `property_zero_arg` handling.
2. **Signed Negative-Zero `-0.0` Dropped by `dict.fromkeys` (`src/tracelens/semantic/input_explorer.py`):** Python's `0.0 == -0.0` caused `dict.fromkeys` to discard `-0.0`. Replaced with IEEE-754 bit-pattern deduplication (`_dedup_float_vals`).
3. **String Whitespace Boundary Blindness (`src/tracelens/semantic/input_explorer.py`):** Added `" a "` and `"a "` before `cross_type_probe:None` for `str` parameters, plus `"a"` for untyped parameters.
4. **Iterator `0x...` Memory-Address False Positives & Cross-Type `TypeError` Noise (`diff_runner.py`, `fix_validator.py`):** Consumed non-generator iterators (`zip`, `map`, `filter`, `enumerate`) up to `max_items`, normalized `0x...` addresses in fallback `repr`, and suppressed `TypeError` message-only noise on `cross_type_probe` inputs.
5. **Same-Module Base Classes & `src/`-Layout Snapshot Resolution (`diff_runner.py`, `fix_validator.py`):**
   - Allowed `_supports_zero_arg_instance` to resolve same-module base classes (e.g. `SpecifierSet(BaseSpecifier)`).
   - Fixed `_HIST_WORKER_SCRIPT` in `fix_validator.py` to add `<snap>/src` to `sys.path` and instantiate `instance_zero_arg` / `property_zero_arg` receivers before calling methods.
6. **Fair CrossHair Adapter Exit-Code Fix (`benchmarks/stage6b/adapters.py`):** Fixed `run_crosshair_case` so CrossHair `diffbehavior` exit code `1` (which CrossHair emits when `Given:` finds a divergence) is properly credited.

---

## 3. Preliminary Stage 6C Results (Corrected Scoring)

The Stage 6C dataset (`benchmarks/stage6c/`) is preliminary and self-authored: **8 external OSS commits** (`pypa/packaging`, `more-itertools/more-itertools`) and **6 differential Python construct cases** (14 cases total; `ground_truth_verification.json` records `14/14` sampled verification). It is not an untouched, preregistered independent holdout.

**Corrected scoring rules:** runs with status `error`, `timeout`, `unsupported` or `not_evaluated` are excluded from the confusion matrix and evidence averages. Only evaluated predictions count. Evidence fields are gated by epistemic status: `UNKNOWN`/`UNSUPPORTED` receive only `explanation`; historical evidence counts only for validated non-equivalent fixes with executed pre/post observations; `reproducer_valid` requires an executed verification.

### Overall Stage 6C Results (Corrected)
| Tool | Version | Scored / Total | Excluded | TP / FP / FN / TN | Precision | Recall | F1 | Actionable Yield | Core Evidence (0-1) |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|
| **TraceLens** | `0.1.0` | 10 / 14 | 4 unsupported | **5 / 0 / 1 / 4** | **1.0000** | **0.8333** | **0.9091** | **4** | **0.5667** |
| **CrossHair** | `0.0.104` | 9 / 14 | 3 unsupported, 2 error | 2 / 0 / 3 / 4 | 1.0000 | 0.4000 | 0.5714 | 2 | 0.2778 |
| **AppMap** | `4.0.0` | 0 / 14 | 2 error, 5 timeout, 7 not evaluated | n/a | n/a | n/a | n/a | n/a | n/a |
| **Pynguin** | `unavailable` | 0 / 14 | 14 not evaluated | n/a | n/a | n/a | n/a | n/a | n/a |

*Note:* AppMap's stored artifact came from a head-only harness. Collection/import errors (`C6-01`, `C6-06`) are errors, not regressions. The adapter now runs parent and fix snapshots differentially; AppMap must be rerun before it can be compared. Pynguin was not installed, so it is reported as **not evaluated**, not as a 0-score.

### Matched Shared-Subset Comparison (Corrected, Preliminary)
TraceLens vs CrossHair on **8 shared evaluated cases** (`C6-05`, `C6-09`, `C6-10`, `C6-11`, `C6-12`, `C6-13`, `C6-15`, `C6-16`):
- TraceLens: `TP/FP/FN/TN = 4/0/0/4`, `Precision = 1.0000`, `Recall = 1.0000`, `F1 = 1.0000`, `Actionable Yield = 4`, `Core Evidence = 0.5625`
- CrossHair: `TP/FP/FN/TN = 2/0/2/4`, `Precision = 1.0000`, `Recall = 0.5000`, `F1 = 0.6667`, `Actionable Yield = 2`, `Core Evidence = 0.2917`
- Relative F1 difference on this 8-case subset: `(1.0000 - 0.6667) / 0.6667 = +50.00%` (2-event difference; statistically fragile).

TraceLens vs AppMap / Pynguin: **no shared evaluated cases** (`0`), so no relative comparison is reported.

### Reproduction & Transparency
- Results JSON: `docs/validation/artifacts_stage6c/stage6c_results.json` (includes `scoring_note`, per-record status/applicability, and excluded-record handling).
- Recomputed metrics use `benchmarks.stage6b.scoring.compute_metrics` and `compute_matched_comparison`; report values must match the JSON.
- Synthetic construct cases (`C6-11`..`C6-16`) and OSS cases (`C6-01`..`C6-10`) are not separated in the table above; breakdown is visible per record.
- Confidence intervals are not yet computed; N is small (8-14) and the dataset is not an untouched holdout.

---

## 4. Remaining Limitations

1. **Missing External Test Dependencies (`C6-01`, `C6-03`):** `packaging`'s test suite imports `pretend`, which is absent from `.venv` and `OsSandbox`; `C6-01` (`mac_platforms`) also calls `subprocess.run` transitively, and `C6-03` (`_tokenizer.py`) changed a module-level regex dict without changing a function.
2. **External Inheritance (`OSS-09` in Stage 6B):** `TimestampSigner(Signer)` requires constructor arguments (`secret_key`) and an external base class across files.
3. **AppMap Not Yet Rerun:** the stored AppMap records are from the old head-only harness and are marked `not_evaluated`/`error`; rerun with the differential adapter is required.
4. **Pynguin Reproducibility:** Pynguin (`0.48.0`) requires Python 3.11 and was not reinstalled after the host restart. It is reported as `not_evaluated`.
5. **Dataset Independence:** Stage 6C was used during iterative fixes and includes self-authored construct cases; a fresh preregistered independent holdout is still required before any superiority claim.
