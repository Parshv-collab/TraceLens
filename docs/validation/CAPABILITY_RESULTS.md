# Capability & CLI Validation Results

Raw outputs saved in [cli_validation_results.json](artifacts/cli_validation_results.json).

## 1. Blind Evaluation vs `GROUND_TRUTH_REGISTER.md`

| Experiment | Ground Truth | TraceLens Initial Result | Defect Found & Fixed? | TraceLens Post-Fix Result | Outcome |
|---|---|---|---|---|---|
| `c2 -> c3` (`compute_tier_discount_pct`) | Equivalent refactor | `UNKNOWN` (unbounded int) | Yes (`normalized-ast` equivalence in `engine.py`) | `EQUIVALENT_REFACTOR` (`normalized-ast`) | **True Negative** |
| `c3 -> c4` (`bulk_bonus_points`) | Behavioural regression (`qty >= 1`) | `SILENT_BUG_DETECTED` (`{'qty': 1}`, `2` vs `3`) | — | `SILENT_BUG_DETECTED` (`{'qty': 1}`) | **True Positive** |
| `c4 -> c5` (`is_free_shipping_eligible`) | Boundary regression (`5000, False`) | `SILENT_BUG_DETECTED` (`{'is_vip': 0, 'total_cents': 5000}`) | — | `SILENT_BUG_DETECTED` (`{'is_vip': 0, 'total_cents': 5000}`) | **True Positive** |
| `c5 -> c6` (`effective_reorder_level`) | `None`-guard deletion (`override=None`) | `[]` (missed!) | Yes (`include_deletions=True` in `git_scope.py` + `has_none` in `solver.py`) | `SILENT_BUG_DETECTED` (`{'base_level': -100, 'override': None}`) | **True Positive** |
| `c6 -> c7` (`is_high_margin_unit`) | Short-circuit `ZeroDivisionError` (`qty=0`) | `SILENT_BUG_DETECTED` (`{'qty': 0, 'total_cents': -100}`, `False` vs `ZeroDivisionError`) | — | `SILENT_BUG_DETECTED` | **True Positive** |
| `bisect` (`0d5dac8..cc0e8a4`, `is_free_shipping_eligible`) | First bad commit `cc0e8a4` | `cc0e8a4` in 2 steps (`{'is_vip': 0, 'total_cents': 5000}`) | — | `cc0e8a4` in 2 steps | **Exact Match** |
| `mutate` + `synth-tests` (`e13df8d..b67987f`, `loyalty_multiplier`) | `>= 100` -> `>` survives; witness `100` | `71.4%` (`5 killed, 2 survived`); synthesized `assert loyalty_multiplier(points=100) == 2` (`1/1` verified killer) | — | `1/1` verified killer | **Exact Match** |

## 2. All 11 Public CLI Subcommands Exercised
- `check-expr`: `DIFFERENT`, `EQUIVALENT`, `UNSUPPORTED` (`len(x)`), `ERROR` (`x +`), and `rc=2` on `--type bad`.
- `record`, `history`, `compare`: Recorded `run-0001`, `run-0002` (`rc=0`), compared with `rc=0`.
- `mine-domains`: Extracted observed `var_types` (`int`, `none`) across executed functions (`rc=0`).
- `mutate` (`--runner pytest --semantic`), `synth-tests`, `verify-refactor`, `bisect`, `history-diff`, `investigate` (`--html --sarif`): All executed with `rc=0`.
- Negative CLI cases: `err_bad_rev` (`rc=2`), `err_missing_dir` (`rc=2`), `empty_investigate` (`rc=0`, 0 findings).
