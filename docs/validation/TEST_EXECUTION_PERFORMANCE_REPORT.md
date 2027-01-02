# TraceLens — Test Execution Performance & Layered Verification Report

## 1. Executive Summary

At baseline `7d78936` (`origin/main`), the complete TraceLens Python suite took **`748.39s` (`12m28s`) serial** and **`299.35s` (`4m59s`, `926.64s` user CPU) under `pytest -n 8`**. Empirically profiling all suites showed two dominant, non-obvious bottlenecks rather than slow assertions:
1. Five subprocess runners passed both `python -B` (`dont_write_bytecode=True`) and `PYTHONPYCACHEPREFIX=<tmpdir>`, invalidating `/usr/lib/python3.14/__pycache__` and `.venv/__pycache__` and forcing CPython to re-parse and re-compile 100+ stdlib/pytest files per subprocess (**`+950 ms` wasted per subprocess**).
2. `svc_synth_tests` hardcoded `jobs=1`, and both mutation testing and closed-loop test synthesis spawned cold `pytest` / `unittest` CLI processes per mutant/candidate instead of reusing a sterile copy-on-write forked supervisor.

Without removing tests, weakening assertions, reducing timeouts/limits, or editing benchmark ground truth, TraceLens verification now achieves:
- **Complete Python release suite (`pytest -n 8 -q`, 568 tests):** **`299.35s` -> `89.07s` (`3.36x` faster wall time, `-70.2%`, `247.79s` user CPU)**
- **Total serial runtime (`pytest -n 0`, all 6 suites):** **`748.39s` -> `282.44s` (`2.65x` faster)**
- **Fast smoke gate (`Tier 1`, 28 checks):** **`2.92s` wall** (`2.40s` pytest)
- **Fast regression suite (`Tier 2`, 456 unit + security tests, `-n 8`):** **`23.02s` wall** (`22.68s` pytest)
- **Cross-module integration + all 6 departments (`Tier 3`, 102 tests, `-n 8`):** **`11.37s` wall** (`11.02s` pytest)
- **Standalone 3-cohort benchmark (`benchmarks/run_benchmark.py --oss-mode local`):** **`48.89s` -> `32.97s`** (`Cohort 1` down from `35.45s` to `19.81s`, `-44.1%`)

---

## 2. Layered Verification Tiers (Zero Silent Exclusions)

Plain `pytest -n 8 -q` continues to run **100% of all tests (568 passed)**. Markers (`smoke`, `regression`, `integration`, `release`) are registered in [pyproject.toml](file:///home/parshv-chandaria/Documents/TraceLens-Platform/pyproject.toml) and wired into [scripts/verify_all.sh](file:///home/parshv-chandaria/Documents/TraceLens-Platform/scripts/verify_all.sh), [CONTRIBUTING.md](file:///home/parshv-chandaria/Documents/TraceLens-Platform/CONTRIBUTING.md), [README.md](file:///home/parshv-chandaria/Documents/TraceLens-Platform/README.md), and [.github/workflows/ci.yml](file:///home/parshv-chandaria/Documents/TraceLens-Platform/.github/workflows/ci.yml).

| Tier | Command | Coverage | Measured Wall Time |
|---|---|---|---:|
| **Tier 1 — Fast Smoke** | `.venv/bin/ruff check src tests examples benchmarks && PYTHONPATH=src:. .venv/bin/pytest -m smoke -q` | Imports, CLI `--help` across all subcommands, AST-only investigation, PDF/HTML reporting, redaction & `OsSandbox` isolation (`28` checks) | **`2.92s`** (`2.40s` pytest) |
| **Tier 2 — Fast Regression** | `PYTHONPATH=src:. .venv/bin/pytest tests/unit/ tests/security/ -n 8 -q` | All `298` unit + `158` security regression tests (`456` tests) | **`23.02s`** (`22.68s` pytest) |
| **Tier 3 — Integration** | `PYTHONPATH=src:. .venv/bin/pytest tests/integration/ tests/departments/ -n 8 -q` | Cross-module integration (`55`) + all 6 department suites (`47`) (`102` tests) | **`11.37s`** (`11.02s` pytest) |
| **Tier 4 — Full Release** | `.venv/bin/ruff check src tests examples benchmarks && .venv/bin/python -m compileall -q src && PYTHONPATH=src:. .venv/bin/pytest -n 8 -q` | Complete `568`-test suite (unit, security, integration, departments, mutation, CLI/HTTP parity, E2E v2, Stage 5 benchmark acceptance) | **`89.07s`** (`88.74s` pytest) |

Documented quick commands:
- **Fast judge/developer verification command:** `.venv/bin/ruff check src tests examples benchmarks && PYTHONPATH=src:. .venv/bin/pytest -m smoke -q`
- **Fast unit+security command:** `PYTHONPATH=src:. .venv/bin/pytest tests/unit/ tests/security/ -n 8 -q`
- **Full Python release verification command:** `./scripts/verify_all.sh` (or `.venv/bin/ruff check src tests examples benchmarks && .venv/bin/python -m compileall -q src && PYTHONPATH=src:. .venv/bin/pytest -n 8 -q`)
- **Standalone reproducible benchmark command:** `PYTHONPATH=src .venv/bin/python benchmarks/run_benchmark.py --oss-mode local --out-json /tmp/benchmark_v3.json --out-md /tmp/BENCHMARK_V3.md` (`32.97s`)

---

## 3. Before vs After Suite & Setup Timing Comparison

### Suite Runtimes (Serial `-n 0` vs Parallel `-n 8`)
| Suite | Tests | Before (`-n 0`) | After (`-n 0`) | Serial Speedup | Parallel (`-n 8`) |
|---|---:|---:|---:|---:|---|
| `tests/unit/` | 295 -> 298 | `99.80s` | **`66.90s`** | `1.49x` | Included in Tier 2 (`23.02s`) |
| `tests/security/` | 158 | `105.15s` | **`43.18s`** | `2.44x` | Included in Tier 2 (`23.02s`) |
| `tests/integration/` | 55 | `36.51s` | **`22.91s`** | `1.59x` | Included in Tier 3 (`11.37s`) |
| `tests/departments/` | 47 | `72.44s` | **`24.33s`** | `2.98x` | Included in Tier 3 (`11.37s`) |
| `tests/e2e/` (`parity + v2`) | 7 | `341.24s` | **`68.16s`** | **`5.01x`** | Included in Tier 4 (`89.07s`) |
| `tests/e2e/test_benchmark.py` | 3 | `93.25s` | **`56.96s`** | `1.64x` | Included in Tier 4 (`89.07s`) |
| **Total Suite (`-n 0`)** | **565 -> 568** | **`748.39s`** | **`282.44s`** | **`2.65x`** | — |
| **Full Suite (`-n 8`)** | **565 -> 568** | **`299.35s`** | **`89.07s`** | — | **`3.36x` faster (`-70.2%`)** |

*Setup/teardown overhead:* Across all 565 baseline tests, slowest recorded fixture teardown was `0.50s` (`test_r3_server_routes.py` HTTP server shutdown x2); total fixture setup/teardown overhead is `< 2%` of total runtime.

*Parallel vs Serial safety:* All 568 tests pass safely under bounded `-n 8` (`tmp_path`, loopback port `0`, isolated temp workspaces `tl_mut_`, `tl_synth_`, `tl_cov_`, `tl_flaky_`). Bounded worker count (`-n 8` locally, `-n 4` in 4-vCPU CI) avoids unbounded `-n auto` process-explosion when xdist workers spawn parallel `run_mutants` subprocesses; serial (`-n 0`) execution is not required for correctness in pytest tests, while standalone external OSS benchmark scripts (`run_benchmark.py`, `benchmarks/stage6d/runner.py`) should run serially to keep per-case timing measurements uncontended.

---

## 4. Top 20 Slowest Individual Tests — Before vs After

Measured with `pytest --durations=0 --durations-min=0.01 -q` per suite (`-n 0` serial calls):

| # | Before | After | Speedup | Test Node ID |
|---:|---:|---:|---:|---|
| 1 | `205.09s` | **`26.84s`** | **`7.64x`** | `tests/e2e/test_cli_gui_parity.py::test_cli_service_and_http_parity_all_18_operations` |
| 2 | `61.98s` | **`14.64s`** | **`4.23x`** | `tests/e2e/test_end_to_end_v2.py::test_cli_investigate_and_all_subcommands_end_to_end` |
| 3 | `60.05s` | **`15.06s`** | **`3.99x`** | `tests/e2e/test_end_to_end_v2.py::test_end_to_end_investigation_all_six_departments_and_reports` |
| 4 | `48.88s` | **`32.74s`** | `1.49x` | `tests/e2e/test_benchmark.py::test_benchmark_local_mode_three_cohorts_schema_and_lab_integrity` |
| 5 | `43.73s` | **`23.61s`** | `1.85x` | `tests/e2e/test_benchmark.py::test_benchmark_missing_lab_fallback_still_evaluates_synthetic_ground_truth` |
| 6 | `40.48s` | **`6.95s`** | **`5.82x`** | `tests/security/test_challenger_parity_probes.py::test_mutation_and_synth_tests_cwd_independence_with_subdir_src` |
| 7 | `28.49s` | **`3.85s`** | **`7.40x`** | `tests/departments/test_dept_d_mutation.py::test_parallel_execution_deterministic_and_survived_explanations` |
| 8 | `24.87s` | **`3.91s`** | **`6.36x`** | `tests/unit/test_hackathon_features.py::test_pytest_mutation_and_closed_loop_test_synthesis` |
| 9 | `20.14s` | **`4.51s`** | **`4.47x`** | `tests/security/test_challenger_parity_probes.py::test_mutate_min_score_threshold_cli_vs_http_and_terminal_exec` |
| 10 | `10.75s` | **`6.02s`** | `1.79x` | `tests/departments/test_dept_d_mutation.py::test_strict_crash_vs_kill_vs_timeout_separation_pytest` |
| 11 | `10.48s` | **`2.66s`** | **`3.94x`** | `tests/departments/test_dept_d_mutation.py::test_witness_to_regression_test_and_class_method_synthesis` |
| 12 | `9.51s` | **`2.63s`** | **`3.62x`** | `tests/security/test_verification_differential.py::test_dept_d_closed_loop_witness_test_synthesis_real_pytest` |
| 13 | `9.38s` | `9.09s` | `1.03x` | `tests/e2e/test_end_to_end_v2.py::test_realworld_lab_orderflow_readonly_investigation` |
| 14 | `8.96s` | **`3.10s`** | `2.89x` | `tests/unit/test_c5_integrations.py::test_c5_cli_pr_analyze_flags_validation_and_post_errors` |
| 15 | `7.38s` | **`3.60s`** | `2.05x` | `tests/integration/test_stage2_integration.py::test_run_investigation_stage2_ast_only_defaults_and_opt_ins` |
| 16 | `7.05s` | **`1.94s`** | **`3.63x`** | `tests/unit/test_c3_flakiness.py::test_c3_live_flaky_vs_deterministic_detection[pytest]` |
| 17 | `5.01s` | **`0.80s`** | **`6.26x`** | `tests/integration/test_integration.py::test_mutation_subprocess_coverage_pragma_and_scoring` |
| 18 | `4.73s` | **`1.04s`** | **`4.55x`** | `tests/unit/test_independent_audit_remediation.py::test_c18_synthesis_property_and_posonly_and_verified_rendering` |
| 19 | `4.30s` | **`1.49s`** | `2.89x` | `tests/integration/test_stage2_integration.py::test_cli_stage2_subcommands_end_to_end` |
| 20 | `3.82s` | **`0.70s`** | **`5.46x`** | `tests/departments/test_dept_d_mutation.py::test_pytest_collection_importerror_is_crashed_and_raises_is_killed` |

---

## 5. Optimisations Implemented & Correctness/Security Guarantees

1. **Eliminated redundant `PYTHONPYCACHEPREFIX` + `-B` recompilation (`runner.py`, `test_synth.py`, `coverage.py`, `analyzer.py`, `tracer.py`):**
   Subprocess execution already uses `-B` (`dont_write_bytecode=True`). Removing `PYTHONPYCACHEPREFIX` stopped CPython from missing system/venv `.pyc` caches (~`1,259 ms -> 308 ms` per pytest call) while preserving zero `__pycache__`/`.pytest_cache` writes inside investigated repositories.
2. **Bounded parallel execution in `svc_synth_tests` ([service.py](file:///home/parshv-chandaria/Documents/TraceLens-Platform/src/tracelens/service.py)):**
   Changed `run_mutants(..., jobs=1, ...)` to `default_mutation_jobs()`, matching `svc_mutate` with deterministic output ordering.
3. **Pre-forked POSIX sterile test supervisor ([_fast_exec.py](file:///home/parshv-chandaria/Documents/TraceLens-Platform/src/tracelens/mutation/_fast_exec.py), `runner.py`, `test_synth.py`):**
   On POSIX unfrozen hosts when `subprocess.run` is unpatched, a clean supervisor pre-imports `pytest` or `unittest` once per worker slot and `os.fork()`s a sterile grandchild process per mutant or synthesized test check, applying per-child `RLIMIT_AS` / `RLIMIT_CPU` limits, `stdin=/dev/null`, sanitized environment, captured stdout/stderr pipes, and wall-clock `SIGKILL` `killpg` timeout cleanup (~`310 ms -> ~154 ms` per `pytest` execution). Automatically falls back to `subprocess.run` when `subprocess.run` is monkeypatched or non-POSIX. Parallelized `filter_equivalent_mutants` precomputation across `ThreadPoolExecutor` when safe.
4. **Content-addressed caches & fast redaction pre-check ([operators.py](file:///home/parshv-chandaria/Documents/TraceLens-Platform/src/tracelens/mutation/operators.py), [security.py](file:///home/parshv-chandaria/Documents/TraceLens-Platform/src/tracelens/security.py)):**
   - Added thread-safe bounded LRU (`_EQ_CACHE`, max `2048` entries) for `check_mutant_equivalence` keyed by SHA-256 of `(orig_fn_src, mut_fn_src, expr_old, expr_new, DomainAssumption.to_dict())` (automatically bypassed if `compare_expressions` or `compare_functions` is monkeypatched) plus immutable `_extract_orig_function_spans` memoization.
   - Added `_DEFAULT_COMBINED_SECRET_RE` single-pass pre-check + `len >= 9` guard in `RedactionPolicy.redact_text` for `DEFAULT_SECRET_PATTERNS`, skipping multi-regex scans on clean text while preserving 100% identical matching semantics and custom pattern support.
5. **CI workflow modernization ([.github/workflows/ci.yml](file:///home/parshv-chandaria/Documents/TraceLens-Platform/.github/workflows/ci.yml)):**
   Expanded Ruff lint across `src tests benchmarks` and structured CI execution into fast-fail Tier 1 (`-m smoke`), Tier 2–3 (`unit/security/integration/departments -n 4`), and Tier 4 (`tests/e2e/ -n 4`) without reducing test coverage.
6. **Characterization tests ([test_subprocess_exec_acceleration.py](file:///home/parshv-chandaria/Documents/TraceLens-Platform/tests/unit/test_subprocess_exec_acceleration.py)):**
   Verified zero `__pycache__`/`.pytest_cache` pollution, `ForkedTestRunner` pass/fail/collection-error/timeout/recovery/monkeypatch fallback parity, `redact_text` accuracy, and equivalence cache invalidation on altered `DomainAssumption` or monkeypatches.
