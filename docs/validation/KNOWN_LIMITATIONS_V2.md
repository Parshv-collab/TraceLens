# Known Limitations (TraceLens v2)

This document records the honest operational, analytical, and security boundaries across all six TraceLens v2 departments and platform runtime controls.

---

## 1. Department A — Source & Change Intelligence (`source/`)
1. **Static Resolution Only**: `build_project_graph()` resolves imports, inheritance (`class_bases` BFS), and call edges purely via `ast`. Dynamic `importlib.import_module()`, `__getattr__`/`__getattribute__`, metaclasses, monkeypatching, runtime decorators that wrap/replace callables, and `eval`/`exec` dispatch are marked `"unresolved"` rather than guessed.
2. **AST Diff Matching Scope**: `diff_ast_sources()` and `diff_source_trees()` compare top-level and class-body definitions using alpha-normalized AST hashes and token-Jaccard similarity. Deeply nested inner functions, major multi-function splits/merges, or non-Python files are outside structural AST pairing.
3. **Syntax-Error Files**: Files with `SyntaxError` are retained in `SourceChangeSet` with `syntax_error` populated and skipped cleanly during symbol/diff extraction rather than failing the whole repository scan.
4. **Incremental Cache Persistence**: `discover_project_incremental()` keys `.tracelens/cache/source_index.json` by `(rel_path, sha256, SCHEMA_VERSION)`. In `--read-only` mode or non-writable directories, it falls back transparently to non-persistent `discover_project()`.
5. **Git Scope Dependency**: `changed_lines()` and `changed_renames()` require a valid local Git repository with accessible parent revisions.

---

## 2. Department B — Precision Semantic Intelligence (`semantic/`)
1. **Bounded-Domain vs. Unbounded Equivalence**:
   - Unbounded `EQUIVALENT` proofs are issued **only** when `normalized-ast`, `cfg-normalized`, or `z3` proves equivalence over the entire declared sort (`int`, `bool`, `str`) without domain truncation.
   - When `int_bounds` is specified with `bounded_exhaustive=True`, or when `str`/`container` checks exhaust finite candidate tables under `bounded_exhaustive=True`, `EQUIVALENT` holds **only over the declared finite domain** (explicitly surfaced in `domain_summary` and `CorrelatedFinding.uncertainty_reasons`).
   - When domains are truncated (`max_checks=4096`, `str_max_len=32`, `container_max_len=16`, or `int_bounds` exceeding exhaustive threshold without Z3 proof), TraceLens honestly returns `UNKNOWN` — **never** `EQUIVALENT`.
2. **Z3 Semantics Deferrals (Intentional Soundness Guards)**:
   - `FloorDiv` (`//`) and `Mod` (`%`) are deferred from Z3 to Python-exact `eval_python_ast` / `builtin-boundary` because Z3's Euclidean division diverges from Python's floor division on negative operands.
   - Mixed `bool`/`int` `IfExp` branches and non-singleton `is`/`is not` identity checks (`int`, `str`) are deferred from Z3 to Python evaluation so `type(True) is not type(1)` and CPython non-interned object identity are never conflated.
   - `None`, floats, lists, tuples, dicts, sets, `.strip()`, `.lower()`, `.upper()`, `.get()`, and single-element indexing (`seq[i]`) are outside Z3 and handled by bounded Python evaluation or marked `UNKNOWN`/`UNSUPPORTED`.
3. **Explicit `str`/Container Opt-In**: String and container semantics (`len`, `startswith`, `endswith`, `strip`, `lower`, `upper`, `get`, slicing, indexing, `in`/`not in`) remain `UNSUPPORTED` unless `DomainAssumption` explicitly enables them via `allow_str_container=True`, `modelled_domain`, or `var_types`.
4. **CFG Function & Loop Lifting Limits (`cfg.py`, `function_lift.py`)**:
   - Loops (`for`/`while`) are statically unrolled up to `max_loop_iterations` (default `8`). If the iteration bound cannot be proven from constants or `int_bounds`, `bounded_by_loop_cap=True` is set and equivalence comparison returns `UNKNOWN` (never `EQUIVALENT`).
   - `try/except` with operations that may raise implicit exceptions (`//`, `%`, subscripting, calls) sets `has_implicit_try_catch` conservatively rather than symbolically modeling every implicit exception edge across arbitrary expressions.
   - Class methods support reading `self.attr` (rewritten to synthetic parameters), but mutating `self.attr`, calling `self.method()`, variadic `*args`/`**kwargs`, keyword-only parameters, generators/yield, `async`/`await`, closures, and general recursion remain `UNSUPPORTED`.
5. **Replay Payload Constraints**: `replay_in_subprocess()` and `replay_function_in_subprocess()` JSON-encode primitives and standard containers (`None`, `bool`, `int`, `str`, `list`, `tuple`, `dict`, `set`). Custom classes, floats in replay encoding, and external I/O objects are not replay-serialized.

---

## 3. Department C — Runtime Intelligence (`runtime/`)
1. **Observed Executions Only**: Runtime comparisons explicitly attach `observed_vs_guaranteed` with `claim_scope="observed_executions_only"` and `guarantees_program_equivalence=False`. Passing traces on observed inputs never prove general equivalence.
2. **Tracing Blind Spots (`missing_event_reasons`)**:
   - `c_extension_frames_untraced`: C extensions and built-in C functions have no Python trace frames.
   - `dynamic_code_frames_skipped`: Dynamically compiled `<string>` / `eval` / `exec` frames are not attributed to project source files.
   - `line_tracing_disabled`: Line-level `state_transitions` are omitted unless `trace_lines=True` is explicitly requested (to avoid per-line overhead).
3. **Multi-Threaded Timing & Snapshot Bounds**:
   - Per-thread `threading.local()` call stacks prevent cross-thread caller→callee edge corruption, and `threads_observed` tracks active Python threads (`multi_thread_interleaving_possible`). However, thread scheduling order, `duration_ms`, and `peak_memory_kb` vary across runs under `sys.settrace` instrumentation overhead, and native OS threads without Python callbacks are invisible to `threading.settrace`.
   - Event storage is bounded (`max_events=2000`, `max_snaps_per_fn=16`, `max_transitions_per_fn=50`, `max_value_length=80`/`160`), setting `truncated=True` and `event_cap_reached_truncated` when reached.
   - Non-primitive/custom objects in locals are represented safely as `<TypeName>` without calling user `__repr__` (preventing side effects during tracing).
4. **Domain Mining Scope**: `mine_domain_assumptions()` only infers types and bounds from `complete=True`, non-corrupt `ExecutionRecord`s; unobserved branches or untested parameter types are left unpinned.

---

## 4. Department D — Mutation Intelligence & Test Synthesis (`mutation/`, `synthesis/`)
1. **Opt-In Test Suite Execution**: Mutation testing (`run_mutation=True`) executes the target repository's `pytest` or `unittest` suite in temporary worker copies.
2. **Crash / Timeout vs. Kill Separation**: Because `CRASHED` (`ImportError`, collection errors, unhandled runtime exceptions) and `TIMEOUT` are strictly separated from assertion-verified `KILLED` outcomes, targets whose mutants trigger frequent `TypeError`s or import failures can show high `CRASHED` rates (e.g., `45/144` crashed mutants in `OrderFlow` `e13df8d..b67987f`).
3. **Coverage Attribution Granularity**: `build_coverage_details()` uses `sys.settrace` during a single baseline test run. Lines executed at module import time are conservatively attributed to `"ALL"` tests, and lines not hit by any baseline test become `UNCOVERED` mutants.
4. **Conservative Equivalent-Mutant Filtering**: `filter_equivalent_mutants` relies on `compare_functions()` under mined/default assumptions. Mutants outside the liftable subset remain `SURVIVED`/`UNCOVERED` rather than being guessed `EQUIVALENT`.
5. **Test Synthesis Scope**: `synthesize_tests_from_mutations()` and `synthesize_regression_tests_from_verdicts()` synthesize closed-loop verified tests for top-level functions and classes with simple positional `__init__` and JSON-serializable witness parameters. Functions requiring `*args`, `**kwargs`, keyword-only arguments, external fixtures, or stateful mocks are skipped cleanly.

---

## 5. Department E — Historical Intelligence (`history_intel/`)
1. **Git DAG & Shallow-Clone Limits**:
   - `semantic_bisect()` defaults to `--first-parent` (`full_dag=False`), so regressions introduced on merged side-branches appear at the merge commit unless `full_dag=True` (`--topo-order` linearization) is requested.
   - Shallow clones (`git clone --depth N`) or missing ancestor commits cause `get_file_at_revision()` to return `None`, recording commits in `ambiguous_commits` (`UNKNOWN`) rather than falsely assuming equivalence.
2. **Rename Tracking Across Bisect vs. Evolution**: `semantic_bisect()` probes a fixed `(rel_path, func_name)` across commits; multi-commit file or symbol renames are handled by `track_symbol_evolution()`, not `semantic_bisect()`.
3. **Commit-Diff Fallback**: When a changed function uses constructs outside Dept B's liftable subset (e.g., complex decorators, `with`, comprehensions, external calls), `analyze_commit_diff()` classifies it as `unverified_change` (`UNKNOWN`/`UNSUPPORTED`) and falls back to diff-verified context-keyed expression comparisons where applicable.

---

## 6. Department F & Platform Security (`correlation/`, `reporting/`, `investigate.py`, `security.py`)
1. **Exact Provenance Linking**: `build_evidence_graph()` requires matching normalized `(file, symbol)` or `(file, lineno_span)` to link cross-department nodes (never linking by bare function name across files). Dynamic wrappers or unmapped aliases remain unlinked.
2. **AST-Only Default vs. Corroborated Classification**: When `run_investigation()` runs in its default AST-only mode (`run_runtime=False`, `run_mutation=False`), semantic `DIFFERENT` verdicts lack independent failure/test corroboration and therefore stay in `unresolved_behavioural_difference` rather than guessing `confirmed_regression` or `intentional_change`.
3. **Report Rendering Caps**: HTML provenance SVG renders up to 36 nodes for readability; PDF reports render up to 50 timeline events and 25 provenance edges and normalize non-Latin-1 Unicode punctuation/math symbols (`—`, `→`, `≥`, `≤`, `≠`) via `_pdf_safe()` for built-in PDF fonts.
4. **Isolation Boundary (`isolation_only_not_security_sandbox`)**:
   - `ExecutionPolicy` enforces `sandbox_claim="isolation_only_not_security_sandbox"`. Subprocess workers with `ResourceLimits` (`RLIMIT_AS`, `RLIMIT_CPU`, `timeout_s`, `stdin=DEVNULL`, `sanitize_env()`) bound resource usage and strip host credentials, **but do not provide an OS security sandbox** (no seccomp, Linux namespaces, chroot, or microVM). Running `--run-runtime`, `--run-mutation`, or `--synth-tests` on hostile untrusted code still requires an external container or VM.
