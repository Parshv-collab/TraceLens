# External & Real-World Validation Report (TraceLens v2)

All metrics in this report are grounded strictly in the recorded validation run output [external_validation_v2.json](artifacts_v2/external_validation_v2.json) and its exported v2 artifacts under `docs/validation/artifacts_v2/`.

---

## 1. Real-World Lab (`OrderFlow` — `TraceLens-RealWorld-Lab`)

Target repository: `/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab` at `HEAD` `c727cc5` (10-commit Git history, 3 scale tiers, verified clean `git_clean_preserved: true`).

### 1.1 Integrated Investigation (`investigate` at `c727cc5`)
- **Exit Code & Latency**: `investigate_rc = 0`, `investigate_s = 3.6793s`, `peak_cli_tracemalloc_kb = 311.5 KB`
- **Investigation ID**: `INV-62f83fe18b7e`
- **Changed Files**: `["src/orderflow/pricing.py"]`
- **Impact Analysis**: `50` affected symbols across root `orderflow.*`, `tests.*`, `tiers.medium.*`, and `tiers.large.*`
- **Classification Counts**:
  - `equivalent_refactor`: `1` (`src/orderflow/pricing.py:compute_tier_discount_pct` — `SEM-0001`, `solver_derived`, `normalized-ast`)
  - `unresolved_behavioural_difference`: `1` (`src/orderflow/pricing.py:is_free_shipping_eligible` — `SEM-0002` + `HIST-0003`, `independently_verified`, witness `{'is_vip': 0, 'total_cents': 5000}`)
  - `confirmed_regression`: `0` (strict non-conflation in AST-only mode without runtime/mutation failure corroboration)
  - `intentional_change`: `0`
  - `test_gap`: `0`
  - `unknown_unsupported`: `0`
- **Artifacts Generated & Verified**:
  - `orderflow_v2.json` (`1,770,707` bytes; `637` evidence nodes, `541` edges, `0` contradictions, `14` timeline entries, `3` correlated findings)
  - `orderflow_v2.sarif` (`14,069` bytes; SARIF v2.1.0, `sarif_results_count = 3`)
  - `orderflow_v2.html` (`html_bytes = 56,868`, zero-CDN interactive HTML)
  - `orderflow_v2.pdf` (`6,596` bytes; `pdf_extractable_chars = 9,113`)

### 1.2 Per-Commit Ground-Truth Verification (`c2 -> c7`)

| Commit Pair | Function | `verify_refactor` Classification | Solver Backend & Status | Verified Witness & Replay | `history_diff` Regressions | Timing (`verify` / `history`) |
|---|---|---|---|---|---:|---|
| `c2 -> c3` | `src/orderflow/pricing.py::compute_tier_discount_pct` | `EQUIVALENT_REFACTOR` | `normalized-ast` (`EQUIVALENT`) | `None` | `0` | `0.1813s` / `0.1881s` |
| `c3 -> c4` | `src/orderflow/pricing.py::bulk_bonus_points` | `SILENT_BUG_DETECTED` | `z3` (`DIFFERENT`) | `{'qty': 1}` (`2` vs `3`) | `1` | `0.2597s` / `0.2739s` |
| `c4 -> c5` | `src/orderflow/pricing.py::is_free_shipping_eligible` | `SILENT_BUG_DETECTED` | `z3` (`DIFFERENT`) | `{'is_vip': 0, 'total_cents': 5000}` (`True` vs `False`) | `1` | `0.2542s` / `0.3028s` |
| `c5 -> c6` | `src/orderflow/inventory.py::effective_reorder_level` | `SILENT_BUG_DETECTED` | `builtin-boundary` (`DIFFERENT`) | `{'base_level': -100, 'override': None}` (`-100` vs `None`) | `1` | `0.2424s` / `0.2475s` |
| `c6 -> c7` | `src/orderflow/utils.py::is_high_margin_unit` | `SILENT_BUG_DETECTED` | `builtin-boundary` (`DIFFERENT`) | `{'qty': 0, 'total_cents': -100}` (`False` vs `ZeroDivisionError`) | `1` | `0.2576s` / `0.2617s` |

### 1.3 Semantic Bisect (`is_free_shipping_eligible`)
- **First Bad Commit**: `cc0e8a497f94139713c367333ed9262fa6099620` (`cc0e8a4`)
- **Steps**: `2`
- **Duration**: `0.306s`

### 1.4 Mutation Testing & Closed-Loop Synthesis (`e13df8d..b67987f`)
- **Total Mutants**: `144` (`evaluable = 144`, `equivalent = 0`, `unsupported = 0`)
- **Status Breakdown**:
  - `killed`: `23`
  - `survived`: `66`
  - `crashed`: `45`
  - `timeout`: `0`
  - `uncovered`: `10`
- **Scores**:
  - `assertion_killed_score`: `16.0%` (`23 / 144`)
  - `equivalent_excluded_score`: `16.0%`
  - `non_passing_rate`: `47.2%` (`(23 + 45 + 0) / 144`)
- **Synthesized Tests**: `synthesized_tests_count = 2`, `synthesized_verified_killers = 2` (both verified to pass on original code and fail on the surviving mutant).

---

## 2. Five Read-Only External Open-Source Repositories

All five external repositories were analyzed read-only under `/tmp/ext_repos/` (`--read-only`, AST-only default) without modifying any target source files.

### 2.1 Aggregate Results Matrix

| Repository | Base..Head | `src` | `investigate` (`rc` / time) | `verify-refactor` (`rc` / time / counts) | `history-diff` (`rc` / time / expr_diffs / reg_cands) | FPs | Graph (`nodes` / `edges`) |
|---|---|---|---|---|---|---|---|
| `pallets/click` | `398f915..433aba8` | `src` | `rc=0` / `17.9403s` | `rc=0` / `0.7061s` (`4 EQUIVALENT_REFACTOR`, `63 UNSUPPORTED`) | `rc=0` / `2.2003s` (`72` diffs / `0` regs) | **`0`** | `1,903` / `4,260` |
| `pytest-dev/pluggy` | `2edab5e..0484f3b` | `src` | `rc=0` / `4.1563s` | `rc=0` / `0.2594s` (`14 UNSUPPORTED`) | `rc=0` / `0.4841s` (`14` diffs / `0` regs) | **`0`** | `574` / `891` |
| `bottlepy/bottle` | `HEAD~5..HEAD` | `.` | `rc=0` / `58.1166s` | `rc=0` / `0.2767s` (`8 UNSUPPORTED`) | `rc=0` / `1.1317s` (`8` diffs / `0` regs) | **`0`** | `1,052` / `1,399` |
| `pallets/markupsafe` | `HEAD~5..HEAD` | `src` | `rc=0` / `2.8649s` | `rc=0` / `0.2045s` (`2 UNSUPPORTED`) | `rc=0` / `0.3050s` (`1` diff / `0` regs) | **`0`** | `154` / `218` |
| `pallets/itsdangerous` | `060bb1c..672971d` | `src` | `rc=0` / `3.0191s` | `rc=0` / `0.2151s` (`0` funcs) | `rc=0` / `0.3439s` (`2` diffs / `0` regs) | **`0`** | `193` / `196` |

### 2.2 Classification & Exported Artifact Verification (SARIF / HTML / PDF)

| Repository | `equivalent_refactor` | `unknown_unsupported` | `confirmed_regression` / `unresolved` | Findings Count | `sarif_results` (v2.1.0) | `html_bytes` | `pdf_extractable_chars` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `pallets/click` | `4` | `68` | `0` / `0` | `72` | `72` (`ext_click_v2.sarif`) | `771,024` (`ext_click_v2.html`) | `267,387` (`ext_click_v2.pdf`) |
| `pytest-dev/pluggy` | `0` | `14` | `0` / `0` | `14` | `14` (`ext_pluggy_v2.sarif`) | `161,831` (`ext_pluggy_v2.html`) | `76,746` (`ext_pluggy_v2.pdf`) |
| `bottlepy/bottle` | `0` | `8` | `0` / `0` | `8` | `8` (`ext_bottle_v2.sarif`) | `109,987` (`ext_bottle_v2.html`) | `42,086` (`ext_bottle_v2.pdf`) |
| `pallets/markupsafe` | `0` | `1` | `0` / `0` | `1` | `1` (`ext_markupsafe_v2.sarif`) | `61,294` (`ext_markupsafe_v2.html`) | `10,781` (`ext_markupsafe_v2.pdf`) |
| `pallets/itsdangerous` | `0` | `2` | `0` / `0` | `2` | `2` (`ext_itsdangerous_v2.sarif`) | `57,069` (`ext_itsdangerous_v2.html`) | `7,086` (`ext_itsdangerous_v2.pdf`) |

### 2.3 Key Analytical Observations
- **v2 Improvement on `pallets/click`**: In v1 (`EXTERNAL_VALIDATION_ROUND2.md`), all `20` checked functions in `click` (`398f915..433aba8`) were `UNSUPPORTED`. With v2 class-method extraction and CFG lifting, `verify-refactor` proved **4** methods `EQUIVALENT_REFACTOR` via `cfg-normalized` (`src/click/_compat.py:_AtomicFile.__enter__`, `src/click/core.py:Option.flag_activation_value`, `src/click/utils.py:_LazyFile.__enter__`, and `src/click/utils.py:_KeepOpenFile.__enter__`), while honestly classifying the remaining `63` callables as `UNSUPPORTED` with **`0` false positives**.
- **Schema-Preserving Redaction Validated on `click`**: `click`'s source graph contains symbols whose names match secret keywords (`click.decorators:password_option`, `click.core:Command._scan_tokens`, `docs.conf:author`). `redact_preserving_schema()` preserved all `1,903` evidence graph nodes and `4,260` provenance edges cleanly with `0` contradictions.
- **Zero False Positives Across All 5 External Repos**: Across `97` total findings (`72 + 14 + 8 + 1 + 2`), `confirmed_regression = 0`, `unresolved_behavioural_difference = 0`, and `history_diff_regression_candidates = 0`.
- **Clean Working Trees**: All external repositories and `TraceLens-RealWorld-Lab` (`c727cc5`) remained clean and unmodified (`git_clean_preserved: true`).
