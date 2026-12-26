# Fixture Project: `TraceLens-RealWorld-Lab` (OrderFlow)

- **Location**: `/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab`
- **HEAD**: `c727cc5` (*"chore: add medium (54-file) and large (104-file) validation tiers"*)
- **Domain**: Inventory, ordering, pricing, tax, stock reservation, mock payment, shipping, reporting, and CLI.
- **Dependencies** (dedicated `.venv`): `tabulate==0.10.0`, `pytest==9.2.0`, Python `3.14.4`.

## Three Tiers
| Tier | Location | Total Files | `.py` Files | Test Suite |
|---|---|---:|---:|---|
| Small | Repository root | 26 | 20 | `17 passed, 1 skipped` |
| Medium | `tiers/medium` | 54 | 44 | `31 passed, 1 skipped` |
| Large | `tiers/large` | 104 | 94 | `56 passed, 1 skipped` |

## Git History (10 Meaningful Commits)
1. `7d311d0`: Initial OrderFlow implementation (`src/orderflow/*`).
2. `0d5dac8`: `pytest` + `unittest` suites, `pyproject.toml`, CI, config, fixtures.
3. `ddbae58`: Behaviour-preserving refactor (`compute_tier_discount_pct`).
4. `d4556ec`: Behavioural regression (`bulk_bonus_points`: `qty * 2` -> `qty * 3`).
5. `cc0e8a4`: Boundary regression (`is_free_shipping_eligible`: `>= 5000` -> `> 5000`).
6. `67bfa90`: `None`-handling regression (`effective_reorder_level`: deleted `None` guard).
7. `edcdadb`: Exception-handling regression (`is_high_margin_unit`: broke short-circuit `ZeroDivisionError` guard).
8. `e13df8d`: Corrective fix restoring Commits 4, 6, 7 (leaving Commit 5 active).
9. `b67987f`: Surviving mutant introduction (`loyalty_multiplier` tested at `50` and `200`, not `100`).
10. `1f10ad8`: Test-only coverage addition (`tests/test_reporting.py`).
