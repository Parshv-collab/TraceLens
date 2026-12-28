# Performance & Parallel Testing Report

## Environment

- **OS**: Linux
- **Python**: `3.14.4` (`.venv/bin/python3`, `pytest 9.2.0`, `hypothesis 6.179.0`, `z3-solver 5.5.0.0`)
- **CPU Cores**: `28` (`24` parallel workers used; `4` cores reserved)

## Measured Test Tier Timings

| Tier | Scope | Workers | Wall Time | Result |
|---|---|---:|---:|---|
| **Fast** | 9 core unit/semantic/security/CLI files (99 tests) | 1 | **8.99s** | 99 passed, 0 failed |
| **Standard (Parallel)** | 28 fast+standard test files (excludes 3 E2E/benchmark/parity files) | 24 (`nproc - 4`) | **101.72s** | 28/28 files passed (`307.94s` sequential sum, **3.03x speedup**) |
| **Extended (Full Suite)** | All 31 test files including `test_benchmark.py`, `test_cli_gui_parity.py`, `test_end_to_end_v2.py` | 1 | **797.71s** (`0:13:17`) | **286 passed, 0 failed, 0 skipped** |

## Desktop & Extension Verification

- **Desktop Frontend (`desktop/`, Vitest)**: `4 passed in 3.59s`
- **VS Code Extension (`integrations/vscode/`, `tsc --noEmit`)**: `0 errors`
