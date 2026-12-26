# External Open-Source Repository Validation

All external repositories were cloned read-only into `/tmp/ext_repos/` and tested without modifying their source code. Raw output: [external_validation.json](artifacts/external_validation.json).

## Repositories Tested
1. **`bottlepy/bottle`** (`4bf4816`): Single-file web framework architecture (`unittest` suite).
2. **`pallets/markupsafe`** (`4e11127`): `src/` package layout (`pytest` suite).

## Results

| Repository | `investigate` (`--html --pdf --sarif`) | `verify-refactor` (`HEAD~5..HEAD`) | `history-diff` (`HEAD~5..HEAD`) |
|---|---:|---:|---:|
| `bottle` (`4bf4816`) | `rc=0` (`1.387s`) | `rc=0` (`0.218s`) | `rc=0` (`0.282s`) |
| `markupsafe` (`4e11127`) | `rc=0` (`0.503s`) | `rc=0` (`0.174s`) | `rc=0` (`0.180s`) |

## Observations & Honest Findings
- **Defect exposed & fixed during external validation**: On the first run, `investigate --pdf` crashed on both `bottle` and `markupsafe` with `fpdf.errors.FPDFException: Not enough horizontal space to render a single character` because `pdf.multi_cell(0, ...)` did not reset `pdf.x = pdf.l_margin`. Fixed in `src/tracelens/reporting/pdf_report.py` (`write_block()` using `pdf.set_x(pdf.l_margin)` and `pdf.epw`), added regression test in `tests/test_z3_and_pdf.py`, and re-verified `rc=0` on both repos.
- **Unsupported constructs**: Real-world web/string-heavy functions in `bottle` and `markupsafe` (classes, decorators, string slicing, C-extension calls, `try/except`) are honestly classified as `UNSUPPORTED` by `verify-refactor` rather than producing false equivalence claims.
- **Known false positive in `history-diff` vs `verify-refactor`**: On `OrderFlow`, `verify-refactor` correctly proves `compute_tier_discount_pct` (`c2 -> c3`) is `EQUIVALENT_REFACTOR`, whereas `history-diff` (`history_intel/commits.py`) extracts `return[0]` (`0` vs `discount`) without the enclosing function's assignments and flags `witness={'discount': 1}`. Use `verify-refactor` for function-level equivalence; unifying `history_intel/commits.py` on `compare_functions()` is tracked as the next cleanup.
