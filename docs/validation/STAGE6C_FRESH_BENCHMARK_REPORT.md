# TraceLens Stage 6C Fresh Competitive Benchmark Report

**Date:** 2027-01-02 (UTC)  
**Frozen protocol:** `docs/validation/STAGE6C_FROZEN_PROTOCOL.md` (SHA-256 `b24e72658de41c76db96d2b6c058c2e401931a3a1db5e481e65d8337310424af`)  
**Frozen implementation commit:** `f981593004517cc7a8fce54c5baec1bed42a5230`  
**Artifacts:** `docs/validation/artifacts_stage6c/`  
**Validation record:** `docs/validation/artifacts_stage6c/score_validation.json` (all checks passed)

This report replaces the preliminary 2026-12-31 Stage 6C report with a fresh
four-tool execution using the frozen Stage 6C protocol. The preliminary report
is kept at `docs/validation/STAGE6C_GOAL_COMPLETION_REPORT.md` for history.

---

## 1. Dataset and provenance

The frozen dataset has **14 cases**, all declared `held_out`:

- **8 OSS cases** from pinned commits in `pypa/packaging` and
  `more-itertools/more-itertools` (`C6-01`, `C6-03`, `C6-05`, `C6-06`,
  `C6-07`, `C6-08`, `C6-09`, `C6-10`).
- **6 differential construct cases** in locally materialized Git repositories
  with manifest hashes (`C6-11` to `C6-16`).

Ground truth: **8 confirmed regressions** (`C6-01`, `C6-03`, `C6-05`, `C6-06`,
`C6-11`, `C6-12`, `C6-13`, `C6-14`) and **6 equivalent changes** (`C6-07`,
`C6-08`, `C6-09`, `C6-10`, `C6-15`, `C6-16`). Independent parent/fix reproducer
verification passed **14/14** (`ground_truth_verification.json`).

**Provenance limitation:** this dataset was evaluated in the preliminary Stage
6C run, so it is **not an untouched independent holdout**. No case was changed
for this run. C-12 (refactor) and S-02 (reporting parity) did not change
detection logic, and no engine tuning was done against this evaluation set.

---

## 2. Tool versions, environment and exact commands

Environment provisioning:

```bash
bash benchmarks/setup_stage6_tools.sh
```

| Tool | Version | Interpreter / binary | Environment |
|---|---|---|---|
| TraceLens | `0.1.0` | `.venv/bin/python` (Python 3.14.4) | project virtualenv |
| CrossHair | `0.0.104` | `/tmp/stage6_cmp_venv/bin/crosshair` | Python 3.11.18, `crosshair-tool==0.0.104` |
| AppMap | `4.0.0` | `/tmp/stage6_appmap_venv/bin/python` | Python 3.11.18, `pytest==8.4.2`, `pretend==1.0.9` |
| Pynguin | `0.48.0` | `/tmp/stage6_pynguin_venv/bin/pynguin` | Python 3.11.18, `pynguin==0.48.0` |

Fresh execution command:

```bash
PYTHONPATH=src .venv/bin/python -m benchmarks.stage6c.runner
```

Cache roots: `/tmp/stage6c_oss` (pinned OSS clones) and manifest-hashed local
differential repositories. The runner clears stale `raw_runs` before running.

Frozen per-case settings:

| Tool | Process timeout | Internal search setting |
|---|---|---|
| TraceLens | none in adapter | engine sandbox/reproducer limits |
| CrossHair | 20 s | `--per_condition_timeout 3` |
| AppMap | 25 s per pytest snapshot | pytest run under AppMap 4.0.0 |
| Pynguin | 20 s per generation run in isolated process group; 15 s per pytest snapshot | `--maximum-search-time 6` |

No tool received the reference reproducer or expected labels. All runs used
isolated worktrees or copies; source repositories were not modified.

---

## 3. Per-case results

Legend: status / positive prediction / core evidence fields (out of 6) / runtime seconds.
`timeout` and `unsupported` are excluded from confusion matrices.

| Case | Ground truth | TraceLens | CrossHair | AppMap | Pynguin |
|---|---|---|---|---|---|
| C6-01 | confirmed regression | unsupported / N / 1 / 114.3 | equivalent / N / 1 / 3.4 | equivalent / N / 1 / 6.0 | timeout / N / 0 / 20.1 |
| C6-03 | confirmed regression | unknown / N / 0 / 66.3 | unsupported / N / 0 / 0.0 | timeout / N / 0 / 25.1 | unknown / N / 3 / 18.8 |
| C6-05 | confirmed regression | regression / Y / 5 / 97.5 | equivalent / N / 1 / 0.5 | timeout / N / 0 / 25.1 | timeout / N / 0 / 20.1 |
| C6-06 | confirmed regression | unsupported / N / 1 / 100.8 | unsupported / N / 0 / 0.0 | timeout / N / 0 / 25.1 | timeout / N / 0 / 20.1 |
| C6-07 | equivalent | unsupported / N / 1 / 89.6 | error / N / 0 / 0.5 | equivalent / N / 1 / 5.5 | timeout / N / 0 / 20.1 |
| C6-08 | equivalent | unsupported / N / 1 / 97.5 | error / N / 0 / 0.4 | timeout / N / 0 / 25.1 | timeout / N / 0 / 20.1 |
| C6-09 | equivalent | unknown / N / 1 / 82.0 | equivalent / N / 1 / 3.4 | timeout / N / 0 / 25.1 | timeout / N / 0 / 20.1 |
| C6-10 | equivalent | unknown / N / 1 / 83.1 | equivalent / N / 1 / 0.6 | timeout / N / 0 / 25.1 | timeout / N / 0 / 20.1 |
| C6-11 | confirmed regression | regression / Y / 6 / 1.9 | regression / Y / 4 / 0.5 | equivalent / N / 1 / 1.0 | regression / Y / 5 / 2.8 |
| C6-12 | confirmed regression | regression / Y / 6 / 1.8 | equivalent / N / 1 / 0.6 | equivalent / N / 1 / 1.0 | unknown / N / 3 / 2.3 |
| C6-13 | confirmed regression | regression / Y / 6 / 1.7 | regression / Y / 4 / 3.4 | equivalent / N / 1 / 0.7 | unknown / N / 3 / 2.2 |
| C6-14 | confirmed regression | regression / Y / 6 / 1.6 | unsupported / N / 0 / 0.0 | equivalent / N / 1 / 0.8 | unknown / N / 3 / 8.4 |
| C6-15 | equivalent | unknown / N / 1 / 1.5 | equivalent / N / 1 / 3.3 | equivalent / N / 1 / 0.7 | unknown / N / 3 / 2.3 |
| C6-16 | equivalent | unknown / N / 1 / 1.8 | equivalent / N / 1 / 0.5 | equivalent / N / 1 / 0.8 | unknown / N / 3 / 2.3 |

Status counts from the fresh records:

- **TraceLens:** 5 regression, 5 unknown, 4 unsupported. All 14 records are
  marked applicable by the adapter; 4 unsupported records are excluded by
  scoring.
- **CrossHair:** 2 regression, 7 equivalent, 3 unsupported (method targets
  `C6-03`, `C6-06`, `C6-14`), 2 error (class targets `C6-07`, `C6-08`).
  Evaluated = 2 + 7 = 9.
- **AppMap:** 8 equivalent, 6 timeout, 0 error/unknown. Evaluated = 8.
- **Pynguin:** 1 regression, 6 unknown, 7 timeout. Evaluated = 7.

---

## 4. Confusion matrices and overall metrics

Excluded records (`error`, `timeout`, `unsupported`, `not_evaluated`) are not
counted in the confusion matrix or evidence averages.

### Confusion matrices (evaluated applicable set)

| Tool | Evaluated / 14 | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|
| TraceLens | 10 | 5 | 0 | 1 | 4 |
| CrossHair | 9 | 2 | 0 | 3 | 4 |
| AppMap | 8 | 0 | 0 | 5 | 3 |
| Pynguin | 7 | 1 | 0 | 4 | 2 |

### Per-tool metrics (each tool's applicable denominator)

| Tool | Precision | Recall | F1 | Actionable yield | Reproducer validity | Core evidence (0-1) | False equivalence | Unsupported | Unknown | Timeout |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **TraceLens** | **1.0000** | **0.8333** | **0.9091** | **4** | **0.8000** | **0.5500** | **0.0000** | 0.2857 | 0.3571 | 0.0000 |
| **CrossHair** | 1.0000 | 0.4000 | 0.5714 | 2 | 1.0000 | 0.2778 | 0.6000 | 0.2143 | 0.0000 | 0.0000 |
| **AppMap** | 0.0000 | 0.0000 | 0.0000 | 0 | n/a | 0.1667 | 1.0000 | 0.0000 | 0.0000 | 0.4286 |
| **Pynguin** | 1.0000 | 0.2000 | 0.3333 | 1 | 1.0000 | 0.5476 | 0.0000 | 0.0000 | 0.4286 | 0.5000 |

Interpretation notes:

- **TraceLens:** TP on `C6-05` (validated historical fix with executed
  pre/post observations) and `C6-11`, `C6-12`, `C6-13`, `C6-14`. The FN is
  `C6-03` (method target, `UNKNOWN`). `C6-14` counts as TP but its reproducer
  was not independently verified, so it is not in actionable yield.
- TraceLens's four TNs (`C6-09`, `C6-10`, `C6-15`, `C6-16`) are `UNKNOWN`
  verdicts on equivalent cases, not `EQUIVALENT` proofs. Under the frozen
  scoring rule an abstention on a negative case is not a positive alert and is
  counted as TN; TraceLens made no false equivalence claim.
- **CrossHair:** 3 method targets unsupported, 2 class targets error. It missed
  confirmed regressions `C6-01`, `C6-05`, `C6-12` by reporting equivalence
  (`false_equivalence_rate = 0.6` on its evaluated positives).
- **AppMap:** now actually evaluated after provisioning `pytest` and `pretend`;
  all 8 evaluated records were conservative `equivalent` results, including
  false equivalence on `C6-01` and `C6-11` through `C6-14`. Six OSS pytest
  snapshots hit the 25 s timeout.
- **Pynguin:** 7 OSS-timeouts; evaluated 7 cases (1 synthetic regression + 6
  unknowns). It detected only `C6-11`; the other evaluated regressions had
  generated tests that did not expose the change.

---

## 5. Matched comparisons (same eligible case set)

Both tools in each comparison are scored on the exact shared case IDs where
both are evaluated. Denoms differ by competitor and must not be mixed.

### TraceLens vs CrossHair

Shared cases (8): `C6-05`, `C6-09`, `C6-10`, `C6-11`, `C6-12`, `C6-13`,
`C6-15`, `C6-16`.

| Tool | TP | FP | FN | TN | Precision | Recall | F1 | Actionable yield | Core evidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TraceLens | 4 | 0 | 0 | 4 | 1.0000 | 1.0000 | **1.0000** | 4 | 0.5625 |
| CrossHair | 2 | 0 | 2 | 4 | 1.0000 | 0.5000 | **0.6667** | 2 | 0.2917 |

Primary frozen target: matched-set F1 relative improvement over CrossHair:

```
(1.0000 - 0.6667) / 0.6667 = 50.0%  (exact: (1 - 2/3) / (2/3) = 50.0%)
```

**The frozen 50% target is met on this matched set.** This is a comparison on
8 previously exposed cases, not an untouched independent holdout, so it does
not justify a broad superiority claim outside this protocol.

### TraceLens vs AppMap

Shared cases (6): `C6-11` to `C6-16`.

| Tool | TP | FP | FN | TN | Precision | Recall | F1 | Actionable yield | Core evidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TraceLens | 4 | 0 | 0 | 2 | 1.0000 | 1.0000 | 1.0000 | 3 | 0.7222 |
| AppMap | 0 | 0 | 4 | 2 | 0.0000 | 0.0000 | 0.0000 | 0 | 0.1667 |

AppMap matched F1 is zero, so **no relative percentage is calculated** (zero
denominator rule). Counts are reported directly. AppMap's two TNs are
`C6-15`/`C6-16`; its four FNs are false-equivalence predictions on `C6-11` to
`C6-14`.

### TraceLens vs Pynguin

Shared cases (7): `C6-03`, `C6-11` to `C6-16`.

| Tool | TP | FP | FN | TN | Precision | Recall | F1 | Actionable yield | Core evidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TraceLens | 4 | 0 | 1 | 2 | 1.0000 | 0.8000 | 0.8889 | 3 | 0.6190 |
| Pynguin | 1 | 0 | 4 | 2 | 1.0000 | 0.2000 | 0.3333 | 1 | 0.5476 |

Relative matched F1 improvement over Pynguin: **+166.7%** (`0.8889` vs
`0.3333` on 7 shared cases). This is a small shared set; report counts and
shared IDs alongside the percentage. No matched-set percentage is computed
across unequal denominators.

---

## 6. Evidence-quality assessment

Core evidence fields are `concrete_input`, `before_observation`,
`after_observation`, `execution_path`, `explanation` and
`reproduction_instructions`. They are scored with status gates.

- **TraceLens:** 0.5500 overall; 0.5625 on shared-vs-CrossHair cases, 0.7222
  on shared-vs-AppMap, 0.6190 on shared-vs-Pynguin. Unknown/unsupported
  verdicts receive at most `explanation`. `C6-05` historical detection passed
  the stricter gate (validated historical classification, contract violation,
  executed pre/post observations, reproducer input). `C6-14` had a concrete
  witness but reproducer verification was false, reducing actionable yield.
- **CrossHair:** 0.2778 overall; evidence is mostly a `Given:` divergence
  snippet and explanation, with no project execution path. It reports
  `equivalent` for several real regressions, which is a false-equivalence
  risk, not a successful negative observation.
- **AppMap:** 0.1667 overall. Its evaluated results are pass/fail observations;
  it provides no witness or reproduction instructions for synthetic cases. Six
  OSS timeouts leave gaps.
- **Pynguin:** 0.5476 overall; generated tests provide reproduction instructions
  and pass/fail observations when generation succeeds, but it detected only one
  synthetic regression and timed out on 7 OSS modules.
- **S-02 parity:** required report fields are now present across JSON, HTML,
  PDF and SARIF, but evidence completeness here is measured by the frozen
  benchmark adapter and is not increased simply by better report layout.

---

## 7. Runtime and resource comparison

| Tool | Total runtime (14 cases) | Mean runtime per case | Mean peak memory |
|---|---:|---:|---:|
| TraceLens | 741.49 s | 52.96 s | 66,514.3 KB |
| CrossHair | 17.10 s | 1.22 s | not measured (0.0) |
| AppMap | 166.92 s | 11.92 s | not measured (0.0) |
| Pynguin | 179.65 s | 12.83 s | not measured (0.0) |

TraceLens is substantially slower than the competitors. Its OSS cases take
66–114 s each; synthetic cases take ~1.5–2 s. CrossHair is fastest when
applicable; AppMap and Pynguin runtimes include many timeout cases. Only
TraceLens has in-process `tracemalloc` peak memory; comparator memory is not
measured, so no memory-superiority claim is made. Runtime includes subprocess
startup, AppMap recordings, generated-test pytest checks and timeout waiting.

---

## 8. Errors, limitations and honesty notes

1. **Dataset exposure:** all 14 cases were in the preliminary Stage 6C report.
   This is a fresh execution on a fixed dataset, not an untouched holdout.
2. **Different tool applicability:** TraceLens 10/14 evaluated, CrossHair 9/14,
   AppMap 8/14, Pynguin 7/14. Headline per-tool F1 uses different denominators;
   only matched-set rows compare equal denominators.
3. **Different native budgets:** TraceLens has no adapter-level case timeout;
   comparator timeouts are frozen as documented. Runtime comparison is
   therefore operational, not an equal-budget latency contest.
4. **Abstention vs equivalence:** TraceLens TNs are `UNKNOWN` verdicts, not
   `EQUIVALENT` proofs. Scoring counts them as TN under the frozen binary
   detection rule; a stricter equivalence-accuracy metric would show lower
   coverage on equivalent cases.
5. **TraceLens misses:** `C6-03` is `UNKNOWN`; `C6-01`, `C6-06`, `C6-07`,
   `C6-08` are unsupported. OSS method/class constructs and some large-module
   patterns remain a clear weakness.
6. **CrossHair limits:** method targets are unsupported; class targets
   `C6-07`/`C6-08` are errors; CrossHair made false equivalence claims on 3 of
   5 evaluated regressions.
7. **AppMap limits:** six OSS runs timed out; no regression was detected on the
   evaluated set; raw timeout files contain no partial pytest output.
8. **Pynguin limits:** seven OSS runs timed out; only one synthetic regression
   detected. Pynguin process groups are isolated and killed on timeout so no
   workers remain after the run.
9. **S-02/C-12 scope:** C-12 preserves scored behavior and S-02 preserves
   evidence across formats; neither was allowed to tune the benchmark dataset.

---

## 9. Reproducibility instructions

1. Start from frozen implementation commit `f981593` (or the commit containing
   this report plus unchanged frozen protocol).
2. Provision tools:

```bash
bash benchmarks/setup_stage6_tools.sh
```

3. Run the frozen benchmark:

```bash
PYTHONPATH=src .venv/bin/python -m benchmarks.stage6c.runner
```

4. Validate artifacts and scores against the stored records:

```bash
PYTHONPATH=src .venv/bin/python -m pytest -q \
  tests/unit/test_s02_evidence_parity.py \
  tests/unit/test_independent_audit_remediation.py
```

5. Read:
   - `docs/validation/STAGE6C_FROZEN_PROTOCOL.md`
   - `docs/validation/artifacts_stage6c/stage6c_results.json`
   - `docs/validation/artifacts_stage6c/ground_truth_verification.json`
   - `docs/validation/artifacts_stage6c/score_validation.json`
   - `docs/validation/artifacts_stage6c/raw_runs/`

**Reproducibility caveat:** OSS clones are resolved from pinned Git refs in
`benchmarks/stage6c/dataset.py`; runtime and timeout records can vary with host
load, so timings are not bitwise reproducible even when detection outcomes are.
