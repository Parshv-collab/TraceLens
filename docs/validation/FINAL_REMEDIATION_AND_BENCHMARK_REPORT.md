# Final Remediation and Fresh Benchmark Report

**Date:** 2027-01-02 (UTC)  
**Repository:** `/home/parshv-chandaria/Documents/TraceLens-Platform`  
**Programme:** C-12 refactoring, S-02 evidence parity, fresh Stage 6C benchmark

## 1. Executive summary

All three workstreams were completed in order:

1. **C-12 (large-function refactor):** characterisation tests were added before
   restructuring and the refactor preserved the pinned normalized digest and
   public interface.
2. **S-02 (evidence parity):** a shared canonical evidence view now feeds
   HTML, PDF and SARIF, with JSON as the canonical data model. All eight
   representative parity cases are covered by cross-format tests.
3. **Fresh Stage 6C benchmark:** the protocol was frozen before execution and
   all four tools were freshly executed on the same 14-case dataset with
   14/14 independently verified ground truth. AppMap and Pynguin now produced
   real fresh execution records; no old records were reused.

The full Python regression suite passed: **559 passed in 362.07s**. Focused
C-12/S-02 tests and Ruff passed. Artifact and score validation passed all
checks (`score_validation.json`).

Primary frozen benchmark target: **matched-set F1 relative improvement over
CrossHair of at least 50%**. Fresh result on 8 shared cases:
TraceLens F1 `1.0000` versus CrossHair `0.6667`, relative improvement **50.0%**
(exact). This target is met on the frozen evaluation set. The dataset was
previously used in the preliminary Stage 6C report and is not an untouched
holdout, so no broad superiority claim is made beyond this protocol.

---

## 2. Commits and Git state

Commits created in this programme (all pushed to `origin/main`):

| Commit | Purpose |
|---|---|
| `d54d1ce` | C-12 characterisation tests for `compute_predictive_impact` |
| `c300de0` | C-12 refactor into cohesive helpers |
| `e6db79f` | S-02 shared evidence contract and HTML/PDF/SARIF parity |
| `ba5a552` | Fix probabilistic PDF stream extraction test helper |
| `e304319` | Freeze Stage 6C protocol and harden adapter evidence gates |
| `3015828` | Provision packaging `pretend` test dependency for AppMap |
| `f981593` | Isolate Pynguin process group and clear stale raw runs |

The fresh benchmark started from `f981593` (`git_head` recorded in
`stage6c_results.json`). Final documentation and artifact commit follows this
report; the working tree is checked clean after that commit.

---

## 3. Deliverables

1. **C-12 refactoring report:** `docs/validation/C12_LARGE_FUNCTION_REFACTOR_REPORT.md`
2. **C-12 characterisation/regression tests:**
   `tests/unit/test_c12_scorer_characterization.py`
3. **S-02 implementation:** `src/tracelens/reporting/evidence_contract.py` and
   updates to `html_report.py`, `pdf_report.py`, `sarif.py`,
   `stage3_sections.py`, `stage5_sections.py`; report in
   `docs/validation/S02_EVIDENCE_PARITY_REPORT.md`
4. **Cross-format parity tests:** `tests/unit/test_s02_evidence_parity.py`
5. **Fresh benchmark protocol:** `docs/validation/STAGE6C_FROZEN_PROTOCOL.md`
6. **Fresh per-tool execution records:**
   `docs/validation/artifacts_stage6c/raw_runs/{tracelens,crosshair,appmap,pynguin}/`
7. **Corrected benchmark artifacts:**
   `docs/validation/artifacts_stage6c/stage6c_results.json`,
   `ground_truth_verification.json`, `score_validation.json`
8. **Detailed competitive comparison report:**
   `docs/validation/STAGE6C_FRESH_BENCHMARK_REPORT.md`
9. **Updated known limitations:** section 7 of
   `docs/validation/KNOWN_LIMITATIONS_V2.md`
10. **Final Git and verification report:** this document

---

## 4. Benchmark summary

Frozen dataset: 14 cases (8 OSS, 6 differential constructs), 8 confirmed
regressions, 6 equivalent changes. Ground truth 14/14 verified.

### Per-tool overall metrics

| Tool | Version | Evaluated / 14 | TP | FP | FN | TN | Precision | Recall | F1 | Actionable yield | Core evidence |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TraceLens | 0.1.0 | 10 | 5 | 0 | 1 | 4 | 1.0000 | 0.8333 | 0.9091 | 4 | 0.5500 |
| CrossHair | 0.0.104 | 9 | 2 | 0 | 3 | 4 | 1.0000 | 0.4000 | 0.5714 | 2 | 0.2778 |
| AppMap | 4.0.0 | 8 | 0 | 0 | 5 | 3 | 0.0000 | 0.0000 | 0.0000 | 0 | 0.1667 |
| Pynguin | 0.48.0 | 7 | 1 | 0 | 4 | 2 | 1.0000 | 0.2000 | 0.3333 | 1 | 0.5476 |

### Matched comparisons

| Comparison | Shared cases | TraceLens TP/FP/FN/TN, F1 | Competitor TP/FP/FN/TN, F1 | Relative F1 note |
|---|---:|---|---|---|
| TraceLens vs CrossHair | 8 | 4/0/0/4, `1.0000` | 2/0/2/4, `0.6667` | **+50.0%** (primary target met) |
| TraceLens vs AppMap | 6 | 4/0/0/2, `1.0000` | 0/0/4/2, `0.0000` | Not calculated (zero denominator); counts reported |
| TraceLens vs Pynguin | 7 | 4/0/1/2, `0.8889` | 1/0/4/2, `0.3333` | +166.7% (small shared set) |

All matched comparisons use identical shared case IDs for both tools. Error,
timeout, unsupported and not-evaluated records are excluded from the confusion
matrix and are never counted as TP or TN. AppMap and Pynguin were truly executed
with real environments; their timeouts/unknowns are reported honestly.

---

## 5. Final classification

### Fixed and verified

- **C-12:** `compute_predictive_impact` refactored from a 667-line function to
  an 87-line orchestration function with cohesive helpers; characterization
  tests, focused tests, Ruff and full suite passed.
- **S-02:** canonical evidence parity implemented across JSON, HTML, PDF and
  SARIF; all eight representative parity cases pass; focused tests, security
  reporting tests, Ruff and full suite passed.
- **Report test robustness:** flaky PDF stream extraction fixed in `ba5a552`;
  repeated test runs and full suite passed.
- **Fresh Stage 6C execution:** protocol frozen, 14/14 ground truth verified,
  all four tools freshly executed, artifacts validated and scores independently
  recomputed within rounding tolerance.
- **AppMap fresh evaluation:** parent-vs-fix differential adapter with
  collection/import errors as errors; AppMap evaluated 8 cases (6 timeouts, no
  regressions, 3 TN).
- **Pynguin fresh evaluation:** environment verified; version `0.48.0`; 7 cases
  evaluated, 7 timeouts, 1 TP; process-group cleanup verified.
- **CrossHair fresh evaluation:** version `0.0.104`; method targets unsupported,
  unsupported analysis separated from equivalence, false equivalence recorded.

### Implemented but not fully verified

- **Held-out independence:** the Stage 6C set was previously exposed in the
  preliminary report. The fresh run is reproducible on the frozen set but is
  not an untouched independent holdout.
- **Equal-budget comparison:** adapter timeouts/search limits reflect native
  tool behavior and are frozen/documented, but are not uniform; runtime
  comparison is operational rather than an equal-budget latency contest.
- **Memory comparison:** comparator memory is not measured; only TraceLens peak
  memory is recorded.

### Deferred

- **Untouched independent holdout evaluation:** not performed in this
  programme. If required, a new untouched held-out set should be registered
  before running and never used for tuning.
- **Engine improvements for missed Stage 6C cases:** `C6-03` (`UNKNOWN`),
  `C6-01`/`C6-06`/`C6-07`/`C6-08` (`UNSUPPORTED`) and `C6-14` reproducer
  verification remain known weaknesses. No tuning was performed against the
  final Stage 6C set.

### Unsupported

- CrossHair `diffbehavior` method targets (`C6-03`, `C6-06`, `C6-14`) are
  recorded as unsupported by that adapter, not as equivalence.
- TraceLens reports `C6-01`, `C6-06`, `C6-07`, `C6-08` as `UNSUPPORTED`.
- S-02 does not fabricate a universal severity field; severity appears only
  when present in source finding details.

### Not evaluated

- No tool record was fabricated as `not_evaluated` in the fresh run: CrossHair,
  AppMap and Pynguin all had working environments. Pynguin's missing-binary
  path remains covered by unit tests and records exact reason when triggered.
- Comparator memory and untouched-holdout generalization were not evaluated.

---

## 6. Verification commands and results

- Focused C-12/S-02/reporting tests and Ruff: passed.
- Focused audit remediation benchmark guards: `8 passed`.
- Full regression checkpoint after all engineering changes:
  `PYTHONPATH=src .venv/bin/pytest -n 8 -q` → **559 passed in 362.07s**.
- Benchmark artifact validation:
  `docs/validation/artifacts_stage6c/score_validation.json` →
  `all_checks_passed: true` (10/10 checks).
- Fresh runner output:
  ground truth verified `True`; 14 cases; 14 records for each of TraceLens,
  CrossHair, AppMap and Pynguin; 53 raw run artifacts present.
