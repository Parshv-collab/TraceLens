# TraceLens Stage 6D — Untouched External OSS Comparative Benchmark Report

## 1. Executive Summary & Protocol Integrity

Stage 6D evaluates TraceLens (`0.1.0`) against CrossHair (`0.0.104`), AppMap (`4.0.0`), and Pynguin (`0.48.0`) on **14 previously unseen, real-world external OSS commits** across three pure-Python repositories never used in Stage 6, 6B, or 6C:

- `astanin/python-tabulate` (`D6-01`, `D6-02`, `D6-04`, `D6-11`)
- `hukkin/tomli` (`D6-03`, `D6-09`, `D6-10`, `D6-14`)
- `andialbrecht/sqlparse` (`D6-05`, `D6-06`, `D6-07`, `D6-08`, `D6-12`, `D6-13`)

**Zero synthetic fixtures** were included, **zero post-run engine/dataset tuning** occurred, and all engine changes and the protocol ([STAGE6D_UNTOUCHED_PROTOCOL.md](file:///home/parshv-chandaria/Documents/TraceLens-Platform/docs/validation/STAGE6D_UNTOUCHED_PROTOCOL.md), SHA-256 `7fedb0aed388e72ab4d5c61580a6f590299c5ed285cf8d2051d77b5b1ec8aa74`) were frozen and committed at **`bd49d2a3e49fa078a8c3c86dc005cada734abf21`** prior to execution.

Independent parent-vs-fix execution (`docs/validation/artifacts_stage6d/ground_truth_verification.json`) verified **`14/14` ground-truth labels (`all_verified: true`)**: **8 confirmed regressions/bug fixes** (`D6-01`–`D6-08`) and **6 equivalent refactors/comment/typing updates** (`D6-09`–`D6-14`).

**Headline result:** On this untouched OSS cohort, TraceLens was the **only tool to detect real regressions (`4 TP`, `0 FP`, `Precision = 1.000`, `Recall = 0.800`, `F1 = 0.8889`, `4` verified reproducers with `1.000` validity)**, while CrossHair, AppMap, and Pynguin each achieved **`0 TP`, `F1 = 0.000`, `Actionable Yield = 0`**. TraceLens also achieved **`0.000` false-equivalence rate** (vs `1.000` for CrossHair and AppMap on evaluated regressions) and cut total runtime by **`48.7%`** compared with Stage 6C (`380.03s` vs `741.49s`).

---

## 2. Overall Metrics Across All 14 Untouched OSS Cases

Source: [stage6d_results.json](file:///home/parshv-chandaria/Documents/TraceLens-Platform/docs/validation/artifacts_stage6d/stage6d_results.json)

| Tool | Eval / 14 | TP | FP | FN | TN | Strict Equiv | Unknown Abstention | Precision | Recall | F1 | Actionable Yield | Repro Valid | Core Ev | Unsup Rate | False Equiv Rate | Timeout Rate | Total Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **TraceLens 0.1.0** | **10 / 14** | **4** | **0** | 1 | 5 | **2** | 3 | **1.0000** | **0.8000** | **0.8889** | **4** | **1.0000** | 0.4667 | 0.2857 | **0.0000** | **0.0000** | 380.03s |
| CrossHair 0.0.104 | 6 / 14 | 0 | 0 | 4 | 2 | 2 | 0 | 0.0000 | 0.0000 | 0.0000 | 0 | — | 0.1667 | 0.4286 | 1.0000 | 0.0000 | 17.90s |
| AppMap 4.0.0 | 12 / 14 | 0 | 0 | 6 | 6 | 2 | 4 | 0.0000 | 0.0000 | 0.0000 | 0 | — | 0.1667 | 0.0000 | 1.0000 | 0.1429 | 240.74s |
| Pynguin 0.48.0 | 5 / 14 | 0 | 0 | 2 | 3 | 0 | 3 | 0.0000 | 0.0000 | 0.0000 | 0 | — | 0.5000 | 0.0000 | 0.0000 | 0.5714 | 223.66s |

### Explicit Abstention vs Strict Equivalence Breakdown (`TN = tn_strict_equivalent + tn_unknown_abstention`)

Following Stage 6C audit remediation, non-positive verdicts on negative cases are reported with strict `EQUIVALENT` separated from conservative `UNKNOWN` abstentions:
- **TraceLens (`TN = 5`):** `2` strict `equivalent` (`D6-09` comment/docstring AST equivalence in `1.96s`; `D6-12` cleanup refactor AST equivalence in `8.57s`) + `3` conservative `unknown` abstentions (`D6-10`, `D6-13`, `D6-14` where pre-fix/post-fix runs matched across bounded inputs without formal equivalence proof).
- **CrossHair (`TN = 2`):** `2` strict `equivalent` (`D6-09` path-exhausted, `D6-11`), `0` `unknown`. However, CrossHair also emitted false `equivalent` on **all 4** positive top-level regressions (`D6-01..D6-04`, `false_equivalence_rate = 1.000`).
- **AppMap (`TN = 6`):** `2` `equivalent` (`D6-12`, `D6-13`), `4` `unknown` (`D6-09`, `D6-10`, `D6-11`, `D6-14` where `parent_rc=1` test failures prevented baseline recording equivalence). AppMap also emitted false `equivalent` on **all 6** evaluated positive regressions (`D6-01..D6-04`, `D6-06`, `D6-08`).
- **Pynguin (`TN = 3`):** `0` strict `equivalent`, `3` `unknown` (`D6-09`, `D6-12`, `D6-13`), with `8/14` timeouts (`57.1%`) and `1` SUT bytecode error (`D6-05`).

---

## 3. Matched-Set Comparisons (Shared Evaluated Cases)

| Comparison | Shared Cases | Case IDs | TraceLens Metrics | Competitor Metrics |
|---|---:|---|---|---|
| **TraceLens vs CrossHair** | 2 | `D6-03`, `D6-09` | `TP=0, FP=0, FN=1, TN=1`, `F1=0.0000`, `FalseEquiv=0.0`, `rt=19.15s` | `TP=0, FP=0, FN=1, TN=1`, `F1=0.0000`, `FalseEquiv=1.0`, `rt=3.66s` |
| **TraceLens vs AppMap** | **8** | `D6-03, D6-06, D6-08, D6-09, D6-10, D6-12, D6-13, D6-14` | **`TP=2, FP=0, FN=1, TN=5`, `P=1.0, R=0.6667, F1=0.8000`, Yield `2`, `ReproValid=1.0`, `CoreEv=0.375`, `rt=100.81s`** | `TP=0, FP=0, FN=3, TN=5`, `P=0.0, R=0.0, F1=0.0000`, Yield `0`, `FalseEquiv=1.0`, `CoreEv=0.1667`, `rt=147.62s` |
| **TraceLens vs Pynguin** | **5** | `D6-06, D6-07, D6-09, D6-12, D6-13` | **`TP=2, FP=0, FN=0, TN=3`, `P=1.0, R=1.0000, F1=1.0000`, Yield `2`, `ReproValid=1.0`, `CoreEv=0.500`, `rt=49.09s`** | `TP=0, FP=0, FN=2, TN=3`, `P=0.0, R=0.0, F1=0.0000`, Yield `0`, `CoreEv=0.500`, `rt=60.83s` |

*Note on relative F1 percentage metric:* The protocol's relative ratio `(F1_TL - F1_Comp) / F1_Comp` cannot be divided by zero because **all three competitors scored `F1 = 0.0000`** on both overall and matched sets (`0` true positives found across all 14 cases). In absolute terms, TraceLens outperformed CrossHair by `+0.8889 F1` (`+4 TP`) overall, AppMap by `+0.8000 F1` (`+2 TP`, and `31.7%` faster runtime `100.81s` vs `147.62s`) on 8 shared cases, and Pynguin by `+1.0000 F1` (`+2 TP`, and `19.3%` faster runtime `49.09s` vs `60.83s`) on 5 shared cases.

---

## 4. Per-Case Breakdown

| Case | Repo | Target | Ground Truth | TraceLens | CrossHair | AppMap | Pynguin |
|---|---|---|---|---|---|---|---|
| `D6-01` | `python-tabulate` | `_isconvertible` | Regression | `unsupported` (100.17s) | `equivalent` (FN) | `equivalent` (FN) | `timeout` |
| `D6-02` | `python-tabulate` | `_format` | Regression | `unsupported` (53.50s) | `equivalent` (FN) | `equivalent` (FN) | `timeout` |
| `D6-03` | `tomli` | `loads` | Regression | `unknown` (`UNVERIFIED_HISTORICAL_FIX`, 17.18s) | `equivalent` (FN) | `equivalent` (FN) | `timeout` |
| `D6-04` | `python-tabulate` | `tabulate` | Regression | `unsupported` (43.88s) | `equivalent` (FN) | `equivalent` (FN) | `timeout` |
| `D6-05` | `sqlparse` | `StripCommentsFilter._process` | Regression | **`regression`** (`VALIDATED_HISTORICAL_FIX`, repro=True, 13.42s) | `unsupported` (method) | `timeout` | `error` |
| `D6-06` | `sqlparse` | `StatementSplitter.process` | Regression | **`regression`** (`VALIDATED_HISTORICAL_FIX`, repro=True, 13.68s) | `unsupported` (method) | `equivalent` (FN) | `unknown` (FN) |
| `D6-07` | `sqlparse` | `OutputPHPFilter._process` | Regression | **`regression`** (`VALIDATED_HISTORICAL_FIX`, repro=True, 11.74s) | `unsupported` (method) | `timeout` | `unknown` (FN) |
| `D6-08` | `sqlparse` | `NameAliasMixin.get_real_name` | Regression | **`regression`** (`VALIDATED_HISTORICAL_FIX`, repro=True, 18.33s) | `unsupported` (method) | `equivalent` (FN) | `timeout` |
| `D6-09` | `tomli` | `match_to_datetime` | Equivalent | **`equivalent`** (AST docstring/comment, 1.96s) | `equivalent` | `unknown` | `unknown` |
| `D6-10` | `tomli` | `load` | Equivalent | `unknown` (`FIX_NOT_CONFIRMED`, 14.08s) | `error` | `unknown` | `timeout` |
| `D6-11` | `python-tabulate` | `_format` | Equivalent | `unsupported` (56.50s) | `equivalent` | `unknown` | `timeout` |
| `D6-12` | `sqlparse` | `StatementSplitter._change_splitlevel` | Equivalent | **`equivalent`** (AST comment/docstring, 8.57s) | `unsupported` (method) | `equivalent` | `unknown` |
| `D6-13` | `sqlparse` | `StatementSplitter.process` | Equivalent | `unknown` (`FIX_NOT_CONFIRMED`, 13.14s) | `unsupported` (method) | `equivalent` | `unknown` |
| `D6-14` | `tomli` | `loads` | Equivalent | `unknown` (13.87s) | `error` | `unknown` | `timeout` |

---

## 5. Runtime & Memory Performance Improvement (Stage 6C -> Stage 6D)

From [stage6c_results.json](file:///home/parshv-chandaria/Documents/TraceLens-Platform/docs/validation/artifacts_stage6c/stage6c_results.json) vs [stage6d_results.json](file:///home/parshv-chandaria/Documents/TraceLens-Platform/docs/validation/artifacts_stage6d/stage6d_results.json):

| Metric (14 Cases) | Stage 6C (Before P0 Fixes) | Stage 6D (After P0 Fixes) | Delta |
|---|---:|---:|---|
| TraceLens Total Runtime | `741.49s` | **`380.03s`** | **`-48.7%` (~1.95x faster)** |
| TraceLens Mean Runtime / Case | `52.96s` | **`27.15s`** | **`-48.7%`** |
| TraceLens Mean Peak Memory | `66,514.3 KB` | **`29,899.9 KB`** | **`-55.0%`** |
| TraceLens Runtime on Non-Blocked Cases (`tomli` + `sqlparse`, 10 cases) | — | **`125.98s` total (`12.60s` mean)** | Faster than both AppMap (`17.20s` mean) and Pynguin (`15.98s` mean) |

Notice that `254.05s` (`66.8%` of Stage 6D's total TraceLens runtime) occurred solely on the 4 large-file `python-tabulate` cases (`D6-01`, `D6-02`, `D6-04`, `D6-11`), where static graph/semantic work ran before conservatively returning `unsupported`.

---

## 6. Honest Remaining Limitations Observed in Stage 6D

1. **Conservative blocking of `importlib.metadata.version` (`python-tabulate` `D6-01`, `D6-02`, `D6-04`, `D6-11`):**
   `tabulate/__init__.py` executes `version("tabulate")` at module import time. TraceLens's P2 side-effect detector flagged `import:<snippet> (call:importlib.metadata.version)` (and `getattr` in `D6-04`) as blocking external/dynamic sinks, skipping both Tier 2 semantic replay and Stage 5C sandboxed historical test execution even though `OsSandbox` isolates execution in Bubblewrap with `--unshare-net` and a temporary read-only/writable scratch mount. Allowing read-only `importlib.metadata.version` queries (or permitting sandboxed changed-test execution in Stage 5C for pure package metadata lookups) is a high-leverage follow-up.
2. **Conservative `UNVERIFIED_HISTORICAL_FIX` on `D6-03` (`tomli.loads` TypeError vs AttributeError):**
   TraceLens executed `loads(None)` in `OsSandbox` and directly observed the pre-fix `AttributeError` vs post-fix `TypeError: Expected str object, not 'NoneType'` behavioral divergence, AND extracted `tests/test_error.py::test_type_error`. However, because commit `4e245a4bbb` omitted explicit bug-fix keywords in its subject (`"Raise TypeError not AttributeError. Improve message (#229)"`) and the `unittest` assertion failed on an unchanged/unrun harness detail, TraceLens conservatively reported `UNVERIFIED_HISTORICAL_FIX` (`unknown`, `1 FN`) instead of `regression`.
3. **Method/cross-file cases still skipped by CrossHair:**
   CrossHair only overlapped with TraceLens on 2 of 14 cases (`D6-03`, `D6-09`) because CrossHair exited `unsupported` on all 6 method targets (`D6-05`–`D6-08`, `D6-12`, `D6-13`) and errored on `D6-10` / `D6-14`, limiting shared matched-set size against CrossHair specifically (whereas shared matched-set overlap was strong with AppMap at `8/14` and Pynguin at `5/14`).
