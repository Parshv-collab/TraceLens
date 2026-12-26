# Ground-Truth Register (Blind Validation Reference)

Kept strictly outside `/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab` so TraceLens has no access to expected answers during validation.

## Commit History Ground Truth (`TraceLens-RealWorld-Lab`)

| Commit | SHA | Category | Affected File & Function | Old Behaviour | New Behaviour | Distinguishing Input(s) | Fixed In |
|---|---|---|---|---|---|---|---|
| 1 | `7d311d0` | Initial implementation | `src/orderflow/*` | N/A | Initial OrderFlow app | N/A | N/A |
| 2 | `0d5dac8` | Tests & metadata | `tests/*`, `pyproject.toml`, etc. | N/A | Baseline test suite (`17 passed, 1 skipped`) | N/A | N/A |
| 3 | `ddbae58` | Behaviour-preserving refactor | `src/orderflow/pricing.py::compute_tier_discount_pct` | Nested early `return`s | Single `discount` variable + `return discount` | None (equivalent for all `(int, bool)`) | N/A |
| 4 | `d4556ec` | Behavioural regression | `src/orderflow/pricing.py::bulk_bonus_points` | `qty * 2` (`qty > 0`) | `qty * 3` (`qty > 0`) | Any `qty >= 1` (e.g., `{"qty": 1}`) | `e13df8d` |
| 5 | `cc0e8a4` | Boundary-condition regression | `src/orderflow/pricing.py::is_free_shipping_eligible` | `total_cents >= 5000` (when `not is_vip`) | `total_cents > 5000` (when `not is_vip`) | `{"total_cents": 5000, "is_vip": False}` (`True` -> `False`) | **Unfixed at HEAD** |
| 6 | `67bfa90` | `None`-handling regression | `src/orderflow/inventory.py::effective_reorder_level` | Returns `base_level` if `override is None` | Returns `override` (`None`) | `{"base_level": 5, "override": None}` (`5` -> `None`) | `e13df8d` |
| 7 | `edcdadb` | Exception-handling change | `src/orderflow/utils.py::is_high_margin_unit` | Returns `False` on `qty == 0` (short-circuit) | Raises `ZeroDivisionError` on `qty == 0` | `{"total_cents": 0, "qty": 0}` (`False` -> `ZeroDivisionError`) | `e13df8d` |
| 8 | `e13df8d` | Corrective fix | `pricing.py`, `inventory.py`, `utils.py` | Broken `c4`, `c6`, `c7` | Restores `c4`, `c6`, `c7`; leaves `c5` (`> 5000`) active | N/A | N/A |
| 9 | `b67987f` | Surviving mutant intro | `src/orderflow/pricing.py::loyalty_multiplier` | `points >= 100` -> `2` else `1` | Tested only at `50` and `200`; `>=` -> `>` survives | `{"points": 100}` | **Surviving at HEAD** |
| 10 | `1f10ad8` | Test-only improvement | `tests/test_reporting.py` | Reporting untested | Adds `test_summarize_and_format_orders` | None (app behaviour unchanged) | N/A |
