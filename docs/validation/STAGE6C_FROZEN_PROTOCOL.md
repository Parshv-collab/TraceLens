# TraceLens Stage 6C — Frozen Benchmark Protocol

**Freeze date:** 2027-01-02 (UTC)
**Protocol owner:** TraceLens benchmark programme
**Status:** Frozen before the fresh four-tool execution.

This document defines the final Stage 6C comparison before any fresh result is
recorded. The dataset definitions, scoring code, adapters and tool environments
must not be changed after the fresh run starts. The runner records the protocol
file SHA-256 and the Git commit that contains this frozen implementation.

---

## 1. Dataset and provenance

The Stage 6C dataset is defined in `benchmarks/stage6c/dataset.py` and has
**14 cases**:

- **8 OSS commit cases** from pinned commits in `pypa/packaging` and
  `more-itertools/more-itertools` (`C6-01`, `C6-03`, `C6-05`, `C6-06`,
  `C6-07`, `C6-08`, `C6-09`, `C6-10`).
- **6 differential Python construct cases** in locally materialized Git
  repositories with a manifest hash (`C6-11` to `C6-16`).

All 14 cases carry the declared split `held_out`. The dataset was previously
used in the preliminary Stage 6C report, so it is **not an untouched independent
holdout**. It is a frozen evaluation set for this fresh execution. No benchmark
case was edited, added or removed for this run.

| Case | Repository | Ground truth | Target | Construct |
|---|---|---|---|---|
| C6-01 | pypa/packaging `3350c96791` | confirmed regression | `packaging.tags.mac_platforms` | top-level function |
| C6-03 | pypa/packaging `7cadc83c9a` | confirmed regression | `packaging._tokenizer.consume` | method |
| C6-05 | more-itertools/more-itertools `af341af7fd` | confirmed regression | `more_itertools.more.replace` | top-level function |
| C6-06 | pypa/packaging `452aeb73d1` | confirmed regression | `packaging.specifiers.SpecifierSet.__eq__` | method |
| C6-07 | pypa/packaging `7ca67dc89c` | equivalent | `packaging.metadata._Validator` | top-level function |
| C6-08 | pypa/packaging `e159f64b08` | equivalent | `packaging.markers.Marker` | top-level function |
| C6-09 | more-itertools/more-itertools `1f1ae93568` | equivalent | `more_itertools.more.stagger` | top-level function |
| C6-10 | more-itertools/more-itertools `9971bedb2d` | equivalent | `more_itertools.more.set_partitions` | top-level function |
| C6-11 | local differential | confirmed regression | `calc.discount_tier` | boundary guard |
| C6-12 | local differential | confirmed regression | `num.normalize_float` | signed negative zero |
| C6-13 | local differential | confirmed regression | `txt.trim_token` | string whitespace |
| C6-14 | local differential | confirmed regression | `box.Box.val` | property descriptor |
| C6-15 | local differential | equivalent | `mathfn.sum_nonneg` | loop vs closed form |
| C6-16 | local differential | equivalent | `clamp.clamp_int` | branch vs min/max |

Ground truth is independent of all four tools. Before tool execution, the
runner runs the case reproducers against the parent and fix snapshots through
`verify_stage6c_ground_truth`. Any case whose independent verification fails
makes the run invalid.

---

## 2. Tool applicability

| Tool | Applicable cases | Unsupported or not-evaluated rules |
|---|---|---|
| TraceLens 0.1.0 | All 14 | A case is still applicable; status gates whether a verdict counts as a detection. |
| CrossHair 0.0.104 | Top-level function targets only | Method targets are `unsupported` with `applicable=false`. Missing binary is `not_evaluated`. Unsupported analysis output is `unsupported`, never equivalence. Errors are `error`. |
| AppMap 4.0.0 | Cases with a test file, run differentially on parent and fix snapshots | Collection/import errors are `error`, never regression. Timeout is `timeout`, with `applicable=false`. |
| Pynguin 0.48.0 | Cases with a testable module, using generated tests checked on fix and parent snapshots | The executable and its sibling Python environment are verified first. Missing or broken environment is `not_evaluated` with the exact reason. Tool run errors are `error`; timeout is `timeout`. |

CrossHair, AppMap and Pynguin each run in an isolated Python 3.11.18 virtual
environment. TraceLens runs in the project `.venv` on Python 3.14.4. All four
tools receive the same parent and fix revisions for a case.

---

## 3. Successful detection and evidence gates

A positive prediction must match the ground-truth confirmed regression and
provide the evidence required by that tool's adapter. Output alone is not a
true positive.

- **TraceLens:** `DIFFERENT` semantic verdict with a concrete verified witness.
  `UNKNOWN` and `UNSUPPORTED` verdicts get no detection credit.
  A historical detection additionally requires a validated classification
  (`VALIDATED_HISTORICAL_FIX` or `PARTIALLY_VALIDATED`), `contract_violated`
  true, executed pre-fix and post-fix observations, and a reproducer input.
  `EQUIVALENT` is the only negative prediction for equivalent ground truth.
- **CrossHair:** a divergence result (`Given:` / `differs`) with exit code 0 or
  1. `No differences found` with exit code 0 is an equivalence prediction.
  Errors, timeouts and unsupported analysis are excluded.
- **AppMap:** generated/parent differential pytest result: parent passes and
  fix fails is a regression prediction; both pass is an equivalence prediction.
  Collection errors are errors. Other failures are unknown.
- **Pynguin:** generated tests pass on fix and fail on parent is a regression
  prediction. Generated tests that pass on both are unknown, never a
  fabricated equivalence claim. No generated tests is an error.

Evidence quality is scored separately from detection. TraceLens evidence is
status-gated: `UNKNOWN` and `UNSUPPORTED` receive only `explanation`. Historical
evidence requires executed observations and a demonstrated contract violation.
A reproducer is valid only after an executed reproducer demonstrates the
difference.

---

## 4. Metrics and denominators

The scoring implementation is `benchmarks/stage6b/scoring.py` and is not changed
after this freeze.

Excluded from the confusion matrix and evidence averages:

- status `error`, `timeout`, `unsupported` or `not_evaluated`;
- timed-out records;
- records with `applicable=false`.

Metrics:

- `TP`, `FP`, `FN`, `TN` on the evaluated applicable set.
- `precision = TP / (TP + FP)`, `0` when denominator is zero.
- `recall = TP / (TP + FN)`, `0` when denominator is zero.
- `F1 = 2 * precision * recall / (precision + recall)`, `0` when denominator is zero.
- `actionable_yield = TP` records with a non-null witness and
  `reproducer_valid is not False`.
- `mean_core_evidence_completeness`: mean fraction of the six universal fields
  (`concrete_input`, `before_observation`, `after_observation`,
  `execution_path`, `explanation`, `reproduction_instructions`) over evaluated
  applicable records.
- `reproducer_validity_rate`: valid reproducers over records with a defined
  `reproducer_valid`.
- `unsupported_rate`, `unknown_rate`, `timeout_rate`: over all records.
- `total_runtime_s`, `mean_runtime_s`, `mean_peak_memory_kb`: over all records.

**Matched comparison:** for each competitor, the shared set is the exact case
IDs where both TraceLens and the competitor are evaluated (applicable, not
timed out, status not excluded). Both tools are scored on that same set with
the same ground truth. Per-tool metrics and matched-set metrics are reported
separately. No percentage is calculated from an unequal denominator or a zero
competitor F1.

**Primary improvement target (defined before execution):** at least **50%
relative improvement in matched-set F1** for TraceLens against CrossHair:

```
relative_f1_improvement = (F1_TraceLens_matched - F1_CrossHair_matched)
                          / F1_CrossHair_matched
```

This percentage is reported only when the matched set is non-empty and
CrossHair matched F1 is greater than zero. All competitors and all secondary
metrics are reported regardless of the primary target. No superiority claim is
made for AppMap or Pynguin when their matched set is empty or their F1 is zero.

---

## 5. Frozen execution settings and commands

- Repository: `/home/parshv-chandaria/Documents/TraceLens-Platform`
- Runner: `PYTHONPATH=src .venv/bin/python -m benchmarks.stage6c.runner`
- Cache roots: `/tmp/stage6c_oss` (OSS clones) and manifest-hashed local
  differential repositories.
- Tool provisioning: `bash benchmarks/setup_stage6_tools.sh`
  - AppMap: `/tmp/stage6_appmap_venv/bin/python`, `appmap==4.0.0` with `pytest==8.4.2` and `pretend==1.0.9` (packaging test dependency), Python 3.11.18
  - Pynguin: `/tmp/stage6_pynguin_venv/bin/pynguin`, `pynguin==0.48.0`, Python 3.11.18
  - CrossHair: `/tmp/stage6_cmp_venv/bin/crosshair`, `crosshair-tool==0.0.104`, Python 3.11.18
  - TraceLens: `.venv/bin/python`, Python 3.14.4, package version 0.1.0
- Artifact directory: `docs/validation/artifacts_stage6c/`

Frozen adapter timeouts and search limits (not changed during this run):

| Tool | Process timeout | Internal search limit |
|---|---|---|
| TraceLens | none in adapter (investigation completes or raises) | sandboxed semantic/reproducer limits inside engine |
| CrossHair | 20 s per case | `--per_condition_timeout 3` |
| AppMap | 25 s per pytest snapshot | pytest run under AppMap 4.0.0 |
| Pynguin | 20 s per generation run in an isolated process group; 15 s per pytest snapshot | `--maximum-search-time 6` |

These limits are frozen as implemented before the run. Differences are
reported as a limitation because the tools have different native execution
models. No tool receives hidden hints, expected labels or access to the
reference reproducer during its run. No source repository is modified; all
tool runs use isolated temporary worktrees or copies.

---

## 6. Output and validation

The runner clears stale `raw_runs` files, then writes:

- `docs/validation/artifacts_stage6c/ground_truth_verification.json`
- `docs/validation/artifacts_stage6c/stage6c_results.json`
- `docs/validation/artifacts_stage6c/raw_runs/<tool>/<case>.txt`

The results file records the protocol SHA-256, Git head, dataset case IDs and
splits, tool versions, per-case records, per-tool metrics, matched comparisons
and the scoring note. After the run, each artifact is inspected for:

1. `ground_truth_all_verified == true` and 14/14 verified cases.
2. 14 records per tool, with valid status/applicable combinations.
3. No error, timeout, unsupported or not-evaluated record counted as TP or TN.
4. Matched comparisons use exactly the same eligible case IDs for both tools.
5. No fabricated Pynguin score if its environment is unavailable.
6. Independent recomputation of metrics from the stored records.

---

## 7. Honesty rules

- If the 50% primary target is not reached, no superiority claim is made. The
  report must identify missed cases and weaknesses, improve the engine without
  changing this protocol or ground truth, and evaluate again only on an
  untouched held-out set.
- This dataset has prior exposure from the preliminary Stage 6C run. If a
  future untouched set is required, it must be registered before running and
  must not be used for tuning.
- No error, timeout, unsupported or not-evaluated case is reported as a true
  negative or as a successful detection.
