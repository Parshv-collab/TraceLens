# External Validation Round 2: Analytical Correctness

Preserves Round 1 ([EXTERNAL_VALIDATION.md](EXTERNAL_VALIDATION.md)) intact. Raw JSON: [external_validation_round2.json](artifacts/external_validation_round2.json).

## 1. Round 1 Audit (Bottle & MarkupSafe)
Exit code `0` in Round 1 did not imply semantic equivalence:
- **`bottle` (`HEAD~5..HEAD`, `4bf4816`)**: `verify-refactor` inspected 1 changed function (`bottle.py:_hkey`) and classified it as `UNSUPPORTED` (*"Statement 'Raise' is outside the pure liftable function subset"*). `history-diff` recorded 7 expression diffs, 0 `regression_candidates`.
- **`markupsafe` (`HEAD~5..HEAD`, `4e11127`)**: `verify-refactor` and `history-diff` inspected 0 changed functions in `src/` (recent commits were docs/CI/packaging).

## 2. Expanded External Diversity (30-Commit Windows, Read-Only)

| Repository | Commit Window | Architecture / Framework | `verify-refactor` | Pre-Fix `history-diff` | Post-Fix `history-diff` |
|---|---|---|---|---|---|
| `pallets/click` | `398f915..433aba8` | `src/` CLI framework (`pytest`) | `20` funcs → `20 UNSUPPORTED` (classes, decorators, calls, `Raise`) | `55` expr diffs, `3` `regression_candidates` (**all 3 FPs**) | `20` expr diffs, `0` `regression_candidates` |
| `pytest-dev/pluggy` | `2edab5e..0484f3b` | `src/` plugin hook system (`pytest`) | `4` funcs → `4 UNSUPPORTED` | `13` expr diffs, `0` `regression_candidates` | `0` `regression_candidates` |
| `pallets/itsdangerous` | `060bb1c..672971d` | `src/` crypto/signing (`pytest`) | `0` funcs | `2` expr diffs, `0` `regression_candidates` | `0` `regression_candidates` |

## 3. False-Positive / False-Negative Register & Root Causes

| Case | Source | Expected | Pre-Fix Output | Classification | Root Cause & Fix |
|---|---|---|---|---|---|
| `OrderFlow` `compute_tier_discount_pct` (`c2 -> c3`) | `OrderFlow` | Equivalent refactor | `history-diff` flagged `return[0]` (`0` vs `discount`, `{'discount': 1}`) | **False Positive** (correctness defect) | `history_intel/commits.py` extracted `return[0]` out of context instead of lifting the function via `compare_functions()`. Fixed by running `compare_functions()` first. |
| `click` `_termui_impl.py:569` (`_pipepager.if[0].test`) | `pallets/click` | Unrelated `if` blocks | Flagged `'not cmd_parts' -> 'WIN'` | **False Positive** | Positional `if[0]` index shifted when an `if` block was inserted. Fixed by keying `if(<cond>)[occ]`, requiring changed-line membership, and requiring identifier overlap. |
| `click` `core.py:3577` (`Option.__init__.if[0].test`) | `pallets/click` | Unrelated `if` blocks | Flagged `'help' -> 'prompt is True'` | **False Positive** | Same positional `if[0]` shift. Fixed as above. |
| `click` `core.py:3982` (`Option.get_help_extra`) | `pallets/click` | `envvar is not None` vs `envvar` in `if` | Flagged `witness={'envvar': None}` | **False Positive** (in `if` truthiness context) | `replay.py` distinguished `bool` (`False`) from `NoneType` (`None`), even though `if <cond>:` only observes `bool(<cond>)`. Fixed by wrapping `if` conditions in `True if (<expr>) else False`. |

## 4. `history-diff` vs `verify-refactor` Determination
This was confirmed to be a **correctness defect** in `history_intel/commits.py` (unsound free-variable extraction on function-local `return <var>`), not merely a scope difference. Fixed in `src/tracelens/history_intel/commits.py` with regression test `test_history_diff_no_false_positives_on_refactor_or_if_truthiness` in `tests/test_hackathon_features.py`.

## 5. Verification After Fixes
- `TraceLens-Platform` full suite: **`.venv/bin/pytest -v` → `31 passed in 8.10s`** (Python `3.14.4`).
- `OrderFlow` (`0d5dac8..cc0e8a4`): `history-diff` now reports **only** `bulk_bonus_points()` (`{'qty': 1}`) and `is_free_shipping_eligible()` (`{'is_vip': 0, 'total_cents': 5000}`) — `0` false positives.
- `pallets/click` (`398f915..433aba8`): `history-diff` now reports `0` false-positive `regression_candidates`.
