# Independent Verification & Security Report (TraceLens v2)

## 1. Verification Methodology & Scope

Independent verification of **TraceLens-Platform v2** (`/home/parshv-chandaria/Documents/TraceLens-Platform`) was conducted via differential testing against independent Python/AST/Git oracles, Hypothesis property-based fuzzing, adversarial boundary probes, and security invariant checks implemented in:
- `tests/test_verification_differential.py` (**19** differential, property-based, and adversarial tests)
- `tests/test_security_v2.py` (**54** unit, parametrized, and Hypothesis security boundary tests)
- `tests/test_security.py` (**6** v1 baseline security regression tests)
- `tests/test_dept_f_reporting.py` (**7** provenance, contradiction, XSS, PDF, SARIF, and redaction tests)

All 162 tests across 15 test files pass (`162 passed in 305.79s`) on `.venv` (Python `3.14.4`, `z3-solver==5.5.0.0`, `fpdf2==2.9.0`, `hypothesis==6.179.0`, `pytest==9.2.0`).

---

## 2. Differential Testing Against Independent Oracles

| Subsystem | Verification Oracle | Coverage & Checks | Result |
|---|---|---|---|
| **Dept A — Source Graph** | Independent recursive AST symbol walker (`_independent_ast_symbol_oracle`) | Verifies `build_project_graph()` discovers every module, function, `async def`, class, nested class, and method across `src/` and `tests/` layouts while remaining resilient to `SyntaxError` files. | **PASS** |
| **Dept A — Incremental Cache** | Fresh `discover_project()` | Verifies `discover_project_incremental()` produces identical `fingerprint` and `FileChangeSummary` tuples across cold runs, warm hits, edits, additions, deletions, and 4 cache-corruption modes (truncated JSON, non-dict JSON, stale `schema_version`, malformed spans). | **PASS** |
| **Dept B — Pure Evaluator (`int/bool/None`)** | Real Python `eval()` (`_real_python_eval`, empty `__builtins__`) | Hypothesis (`max_examples=80`) generates nested arithmetic, comparisons, `is`/`is not`, `and`/`or`, `not`, and `IfExp` over `x, y ∈ [-10..10, 1000, True, False, None]`. Asserts identical `(ok, value, type(value))` or exception class name. | **PASS** |
| **Dept B — `str`/Container Evaluator** | Real Python `eval()` with `SAFE_REPLAY_BUILTINS` | Hypothesis (`max_examples=60`) tests `len`, slicing, `strip`, `lower`, `upper`, `startswith`, `endswith`, `in`, list indexing, and `dict.get()` across randomized `str`, `list[int]`, and `dict[str, int]`. | **PASS** |
| **Dept E — Git History Witnesses** | Raw `git show <rev>:<path>` + `exec()` | Cross-checks `analyze_commit_diff()` witnesses directly against raw `git show` source snapshots for both revisions (`ns_old[fn](**witness) != ns_new[fn](**witness)`). | **PASS** |

---

## 3. Property-Based Testing (Hypothesis)

1. **Structural AST Diff (`test_dept_a_property_structural_ast_diff_renames_and_cross_file_moves`)**: Across 20 generated combinations of function renames, parameter renames, and constants, verifies `diff_ast_sources()` pairs renames (`similarity >= 0.95`), `diff_source_trees()` detects cross-file moves, and `SyntaxError` inputs populate `syntax_error` without crashing valid sibling files.
2. **Semantic Verdict Soundness (`test_dept_b_hypothesis_compare_expressions_soundness_int_bool_none`, `test_dept_b_str_container_compare_expressions_soundness`)**: Across randomized expression pairs under both unbounded (`int_bounds=None`) and bounded (`bounded_exhaustive=True`, `int_bounds=(-3, 3)`) domains:
   - Every `DIFFERENT` verdict carries a non-`None` `verified_witness` that independently diverges under `_real_python_eval()`.
   - Every `EQUIVALENT` verdict never diverges across sampled concrete probes (`[-1000, -2, -1, 0, 1, 2, 1000]` or declared bounded grid).
3. **Mutation Site Validity (`test_dept_d_hypothesis_find_sites_always_produces_valid_python_mutants`)**: Across 40 generated functions combining arithmetic/bitwise operators, comparisons, slices, string/int constants, boolean negation, and `for`/`break`/`continue`, every `MutationSite` from `find_sites()` produces valid compilable Python (`ast.parse()` + `compile()`) via `make_mutant()`.
4. **Secret Redaction Property (`test_redact_structure_property_never_leaks_sensitive_values`)**: Across generated secret key suffixes (`token`, `secret`, `password`, `api_key`, `auth`, `credential`, `private_key`) and arbitrary ASCII payloads, `RedactionPolicy.redact_structure()` replaces sensitive keys with `"[REDACTED]"` and strips `sk-` / `ghp_` tokens.
5. **Git Ref Injection Fuzzing (`test_validate_git_ref_property_rejects_forbidden_chars`)**: Rejects any ref containing whitespace, `\n`, `\t`, `\x00`, `\x1b`, `:`, `\`, `*`, `?`, or `[`.

---

## 4. Soundness & Correctness Bugs Found & Fixed During Verification

Three concrete defects were exposed by adversarial probes and external repository runs during v2 verification and fixed at the root cause:

### 4.1 Z3 Soundness Bug #1: Mixed `bool`/`int` `IfExp` Coercion (`src/tracelens/semantic/solver.py`)
- **Defect**: In Python, `True if x > 0 else 1` returns `True` (`bool`) when `x > 0` and `1` (`int`) otherwise, so it differs in runtime type from `1` (`int`) at `x=1` (`type(True) is not type(1)`). Coercing `bool` branches to Z3 `Int` (`If(b, 1, 0)`) would collapse `True if x > 0 else 1` to `If(x > 0, 1, 1)`, causing Z3 to return `unsat` and falsely claim `EQUIVALENT` against `1`.
- **Fix**: `ast_to_z3()` explicitly rejects mixed `bool`/`int` `IfExp` branches (`if z3.is_bool(b) != z3.is_bool(o): raise ValueError("Mixed bool/int IfExp deferred from Z3")`), and `_try_z3_solve()` rejects top-level sort mismatches (`if z3.is_bool(z_old) != z3.is_bool(z_new) ...: return None`), deferring evaluation to Python-exact `eval_python_ast()` and subprocess replay.
- **Verification**: Covered by `test_dept_b_adversarial_z3_soundness_probes_ifexp_and_is_identity` in `tests/test_verification_differential.py`.

### 4.2 Z3 Soundness Bug #2: Non-Singleton `is` / `is not` Identity (`src/tracelens/semantic/solver.py`)
- **Defect**: In CPython, `x is 1000` evaluates to `False` for non-interned integers, whereas `x == 1000` evaluates to `True` when `x = 1000`. Modeling `ast.Is` / `ast.IsNot` on Z3 integers as value equality (`li == ri`) would falsely prove `x is 1000` equivalent to `x == 1000`.
- **Fix**: `ast_to_z3()` permits `is`/`is not` only for singleton `bool` comparisons (and `bool` vs `int`, which is statically `False`/`True`) while raising `ValueError("Non-singleton 'is' identity deferred from Z3")` for `int` or `str` identity checks so `builtin-boundary` / `eval_python_ast()` evaluates exact Python `is` semantics.
- **Verification**: Covered by `test_dept_b_adversarial_z3_soundness_probes_ifexp_and_is_identity` in `tests/test_verification_differential.py`.

### 4.3 Symbol-Map Over-Redaction Bug Discovered on `pallets/click` (`src/tracelens/correlation/graph.py`)
- **Defect**: Applying `RedactionPolicy.redact_structure()` blindly to `ProjectGraph` (`source_graph`) and commit metadata matched legitimate Python symbol and metadata keys containing substrings from `DEFAULT_SECRET_NAME_WORDS` (e.g., `click.decorators:password_option`, `click.core:Command._scan_tokens`, `docs.conf:author` matching `password`, `token`, `auth`). That replaced entire `SymbolInfo` dicts with the string `"[REDACTED]"`, breaking downstream graph traversal (`AttributeError`/missing symbol nodes).
- **Fix**: Introduced `redact_preserving_schema()` in `src/tracelens/correlation/graph.py` with `_SYMBOL_MAP_KEYS` (`symbols`, `class_bases`, `imports`, `impact_paths`, `var_types`, `type_observations`, `file_diffs`) and `_SAFE_SCHEMA_KEYS` (`author_date`, `author`, `author_name`), preserving structural symbol-map dictionaries while still scrubbing inline token patterns (`sk-`, `ghp_`, `AKIA`, JWT, `Bearer`) and runtime variable snapshots (`var_snapshots`, `state_transitions`). `build_evidence_graph()` also defensively skips non-dict symbol entries.
- **Verification**: Covered by `test_source_graph_sensitive_symbol_names_not_redacted_while_var_snapshots_are` in `tests/test_dept_f_reporting.py` and verified live on `pallets/click` (`398f915..433aba8`).

---

## 5. Boundary & Adversarial Subsystem Checks

- **CFG Short-Circuit, `try/except`, and Capped Loops (`test_dept_b_cfg_short_circuit_try_except_and_capped_loop_soundness`)**:
  - `y != 0 and (x // y) > 1` vs `(x // y) > 1 and y != 0` reports `DIFFERENT` with `verified_witness={'y': 0, ...}` and `ZeroDivisionError` in `replay_outcome`.
  - `try: return x // y except ZeroDivisionError: return -1` vs explicit `if y == 0: return -1` proves `EQUIVALENT` over declared bounded ints.
  - Loops exceeding `max_loop_iterations` set `bounded_by_loop_cap=True`, `loop_bound_proven=False`, and return `UNKNOWN` (never `EQUIVALENT`).
- **Multi-Threaded Tracing & Incomplete Trace Handling (`test_dept_c_multithreaded_no_cross_thread_edge_leakage`, `test_dept_c_corrupt_incomplete_truncated_timed_out_and_caveats`)**:
  - Concurrent `threading.Barrier` workers confirm `threads_observed >= 4` and zero cross-thread caller→callee edge leakage.
  - Corrupt JSON (`{corrupt`, `[]`), event-capped runs (`truncated=True`, `event_cap_reached_truncated`), and timeouts (`timed_out=True`, `complete=False`) yield `Insufficient evidence` and `observed_vs_guaranteed` caveats (`claim_scope="observed_executions_only"`, `guarantees_program_equivalence=False`, `isolation_claim="isolation_only_not_security_sandbox"`).
- **Strict Mutation Scoring & Closed-Loop Synthesis (`test_dept_d_strict_mutant_scoring_invariant`, `test_dept_d_closed_loop_witness_test_synthesis_real_pytest`)**:
  - `CRASHED`, `TIMEOUT`, `UNCOVERED`, and `EQUIVALENT` never inflate `assertion_killed_score`; `UNSUPPORTED` is excluded from `evaluable`.
  - Synthesized `pytest` regression tests are independently executed against both original and mutated code (`rc=0` on original, `rc != 0` on mutant).
- **Non-Conflation Consistency (`test_dept_f_non_conflation_consistency`)**:
  - A `DIFFERENT` verdict without corroborating test failures, runtime regressions, or covering tests stays in `unresolved_behavioural_difference` (never promoted to `confirmed_regression` or `intentional_change`).

---

## 6. Security Boundary & Output Safety Checks

| Security Control | Implementation | Verification Evidence |
|---|---|---|
| **Default Non-Execution & Sandbox Claim** | `ExecutionPolicy` (`allow_execution=False`, `sandbox_claim="isolation_only_not_security_sandbox"`) | `test_execution_policy_defaults_and_sandbox_invariant`, `test_ast_only_default_never_executes_target_and_readonly_fallback` |
| **Path Traversal & Symlink Escape** | `safe_resolve_under()`, `validate_rel_path()`, CLI `_validate_output_path()` | Rejects `..`, `/etc/passwd`, Windows drives, NUL/control chars, and both live and dangling external symlinks (`test_security_v2.py`, `test_platform_security_traversal_symlink_nul_control_and_git_ref_injection`). |
| **Git Ref Injection** | `validate_git_ref()` + `shell=False` + `--` separator | Rejects `--upload-pack=evil`, `-c`, `HEAD..main`, `HEAD@{0}`, `main.lock`, whitespace, NUL/control bytes across `changed_lines`, `get_file_at_revision`, `analyze_commit_diff`, `semantic_bisect`, `run_investigation`. |
| **Secret Redaction & Env Scrubbing** | `RedactionPolicy`, `RedactingFilter`, `sanitize_env()` | Scrubs `sk-`, `gh[pousr]_`, `AKIA`, JWT (`eyJ...`), `Bearer`, and sensitive variable names across nested containers, exceptions, logs, traces, and reports without mutating caller objects; handles cyclic and deep structures (`[CYCLE]`, `[MAX_DEPTH]`). |
| **Replay Isolation** | `replay.py` subprocess with `SAFE_REPLAY_BUILTINS` (opt-in only; `{}` by default) | Blocks `__import__`, `open`, `eval`, `exec`, `getattr`, `compile` (`NameError`). |
| **Resource Limits** | `ResourceLimits` + `make_posix_rlimit_preexec()` (`RLIMIT_AS`, `RLIMIT_CPU`, timeout, output/event caps) | Terminates infinite loops at configured timeout (`timed_out=True`), caps stdout/stderr hashing and trace events. |
| **HTML XSS & Offline Safety** | `html_report.py` `_esc()` + `_safe_json_for_script()` | Escapes `<script>`, `<img onerror=...>`, `<svg onload=...>`, and `</` inside embedded JSON; zero `http://` or `https://` CDN dependencies. |
| **PDF & SARIF Safety** | `pdf_report.py` `_pdf_safe()` + `write_block()`, `sarif.py` | Long unbroken tokens and Unicode math/punctuation render cleanly into extractable PDF bytes (`%PDF-`); SARIF conforms to v2.1.0 schema with `epistemicStatus` and redacted fields. |

---

## 7. Dependency & Reproducibility Assessment

### 7.1 Dependency Footprint
- **Zero new third-party dependencies** were added beyond the existing `.venv` and `pyproject.toml`:
  - Core runtime `dependencies = []` in `pyproject.toml` (100% Python standard library for Dept A, C, D, E, F core, CLI, and HTML/SARIF).
  - Existing optional/dev packages in `.venv`: `z3-solver==5.5.0.0`, `fpdf2==2.9.0` (`fonttools==4.69.1`, `pillow==13.0.0`), `hypothesis==6.179.0` (`sortedcontainers==2.4.0`), `pytest==9.2.0` (`iniconfig==2.3.1`, `packaging==26.4`, `pluggy==1.7.0`, `Pygments==2.21.1`).
  - Optional extras `libcst>=1.1` and `networkx>=3.0` remain unrequired and are not installed in `.venv`.

### 7.2 Reliability & Reproducibility
- **Deterministic Provenance & IDs**: `report_sha256`, `investigation_id`, `evidence_id`, `edge_id`, `contradiction_id`, and `TimelineEntry.seq` are deterministically derived from sorted canonical payloads (`sha256_json()`).
- **Thread-Safe Z3 Solves**: `_try_z3_solve()` creates a fresh `z3.Context()` and `z3.Solver(ctx=ctx)` per call (`test_concurrent_z3_solves_thread_safe`).
- **Read-Only & Non-Mutating Guarantee**: `investigate --read-only` (and `read_only=True`) avoids writing `.tracelens/` caches or run histories; external repositories and `TraceLens-RealWorld-Lab` retain clean `git status` after analysis.
