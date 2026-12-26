# TraceLens-Platform v2: Department Technical Plans

This document captures the engineering specification for each department (**A–F**) plus **Closed-Loop Test Synthesis** and **Central Integration** (`run_investigation`).

---

## Department A — Source & Change Intelligence (`tracelens.source`)

### Goals
Provide deterministic, path-safe, schema-versioned source discovery, Git revision/rename scoping, structural AST change detection, and cross-file symbol/call/impact analysis.

### Module Interfaces
- `discovery.py`: `iter_project_python_files`, `extract_ast_spans`, `discover_project` -> `SourceChangeSet` (`SKIP_DIRS`, `ROOT_SKIP`).
- `cache.py`: `load_source_cache`, `save_source_cache`, `discover_project_incremental` persisting `.tracelens/cache/source_index.json` keyed by `rel_path` + SHA-256 + `SCHEMA_VERSION`.
- `git_scope.py`: `is_test_file`, `parse_diff`, `parse_diff_renames`, `get_raw_diff`, `changed_renames`, `changed_lines`, `get_file_at_revision`, `get_commit_metadata`.
- `ast_diff.py`: `AstNodeEdit`, `AstFileDiff`, `diff_ast_sources`, `diff_source_trees` (alpha-normalized structural hashing and multiset Jaccard similarity for `added`, `removed`, `renamed`, `moved`, `signature_changed`, `body_modified`).
- `graph.py`: `SymbolInfo`, `ProjectGraph`, `ChangeImpact`, `build_project_graph`, `compute_change_impact`.

### Invariants
- All Git refs and relative paths pass `validate_git_ref()` and `validate_rel_path()`; `git` runs with `shell=False` and `--` path separation.
- `discover_project_incremental()` falls back cleanly on missing, corrupt, or schema-mismatched cache files, and writes atomically via temp file + `os.replace`.
- `compute_change_impact()` tracks transitive reverse dependencies across imports, inheritance, and call edges to identify `affected_symbols`, `affected_files`, `affected_tests`, and `impact_paths`.

### Failure Modes & Mitigations
- **Unparseable Python files**: Captured per-file in `FileChangeSummary.syntax_error` / `AstFileDiff.syntax_error` without aborting project discovery.
- **Non-Git directory or shallow clone**: `run_investigation()` catches `RuntimeError` from Git scoping, records an explicit limitation, and proceeds with filesystem discovery.
- **Read-only repositories**: `read_only=True` or cache write `PermissionError` falls back to `discover_project()`.

### Verification Plan
- Unit & property tests in `tests/test_dept_a_source.py`: incremental cache hit/invalidation/corruption recovery, rename/deletion diff scoping, cross-file AST move detection, and transitive impact propagation.

---

## Department B — Precision Semantic Engine (`tracelens.semantic`)

### Goals
Deliver sound, honest equivalence checking and counterexample generation for a well-defined Python expression and function/CFG subset without ever emitting unverified divergence claims.

### Module Interfaces
- `grammar.py`: `UnsupportedConstructError`, `ExpressionSyntaxError`, `ValidatedExpression`, `validate_expr_node`, `validate_expression`, `is_str_container_enabled`.
- `normalize.py`: `normalize_expression` (boolean-safe double-negation elimination, chained comparison desugaring, bool-op flattening, exception-free conditional collapse).
- `engine.py`: `compare_expressions`, `format_domain_summary`, `make_semantic_evidence_id` -> `SemanticVerdict`.
- `function_lift.py`: `UnsupportedFunctionError`, `LiftedFunction`, `lift_function`, `compare_functions`.
- `cfg.py`: `CfgPathOutcome`, `CfgComparisonPlan`, `lift_function_cfg`, `compare_functions_cfg`, `SUPPORTED_EXCEPTION_TYPES`.
- `solver.py`: `SolveResult`, `eval_python_ast`, `outcomes_diverge`, `candidate_values_for_var`, `ast_to_z3`, `build_z3_vars`, `solve_equivalence`.
- `replay.py`: `SAFE_REPLAY_BUILTINS`, `replay_in_subprocess`, `replay_function_in_subprocess` -> `ReplayOutcome`.

### Invariants
- **Soundness of `DIFFERENT`**: Returned **only** when `replay_in_subprocess` or `replay_function_in_subprocess` confirms outcome divergence (checking both value equality and `type(v1) is not type(v2)` or exception mismatch).
- **Soundness of `EQUIVALENT`**: Never claimed if loop iteration caps (`max_loop_iterations`) are reached without proof, if implicit `try/except` paths exist, or if input domains were truncated without a Z3 unbounded proof or explicit `bounded_exhaustive=True`.
- **Z3 Safety**: Z3 defers `FloorDiv` (`//`) and `Mod` (`%`) to Python-semantics boundary evaluation (`builtin-boundary` / `cfg-boundary`) so Z3 Euclidean division never disagrees with Python floor division on negative operands.

### Failure Modes & Mitigations
- **Unsupported syntax / constructs**: Raised as `UnsupportedConstructError` -> `VerdictStatus.UNSUPPORTED` (syntax errors -> `VerdictStatus.ERROR`).
- **Replay timeout or process error**: Treated as `VerdictStatus.UNKNOWN` with populated `ReplayOutcome.error`.

### Verification Plan
- `tests/test_dept_b_semantic.py`, `tests/test_semantic.py`, `tests/test_verification_differential.py`, `tests/test_z3_and_pdf.py`: Hypothesis differential fuzzing comparing `Z3Backend`/CFG solver against Python evaluation, exception/loop/container lifting, and `bool`-vs-`int` divergence checks.

---

## Department C — Runtime Intelligence (`tracelens.runtime`)

### Goals
Observe concrete program executions in isolated subprocesses with secret redaction, bounded resource usage, additive v2 telemetry, and runtime-guided domain mining.

### Module Interfaces
- `tracer.py`: `SAFE_TYPES`, `ISOLATION_NOTE`, `run_traced` -> `ExecutionRecord`.
- `history.py`: `save_run`, `load_runs`, `execution_record_from_dict` (append-only `.tracelens/runs/run-NNNN.json` via `"x"` exclusive mode).
- `compare.py`: `compare_runs(previous_run, current_run, structural_diff=None)` -> structured diff (`change`, `evidence`, `consequence`, `performance_delta`, `completeness_caveats`).
- `domain_miner.py`: `mine_domain_observations`, `mine_domain_assumptions`, `mine_project_domains` -> `dict[str, DomainAssumption]`.

### Invariants
- Target scripts execute in child subprocesses with sanitized environments (`RedactionPolicy.sanitize_env()`), `ResourceLimits`, and POSIX `RLIMIT_AS`/`RLIMIT_CPU`.
- `_to_safe_structure()` avoids calling arbitrary user `__repr__` on non-primitive objects inside traces.
- `load_runs()` normalizes v1 records in memory and marks unreadable/invalid JSON with `corrupt=True` without failing.
- `compare_runs()` attaches explicit completeness caveats when traces are truncated, timed out, multi-threaded (`threads_observed > 1`), or missing line tracing.

### Failure Modes & Mitigations
- **Runaway trace volume / loops**: Bounded by `max_events`, `max_transitions_per_fn`, `timeout_s`, and `max_output_bytes`; sets `truncated=True` / `timed_out=True` and populates `missing_event_reasons`.
- **Untyped/polymorphic variables during mining**: `_resolve_var_type()` refuses to invent an `int` assumption if incompatible container/float types were also observed.

### Verification Plan
- `tests/test_dept_c_runtime.py`: multi-threaded tracing, line-level `state_transitions`, `type_observations`, corrupt history resilience, v1 backward compatibility, and domain mining precision.

---

## Department D — Mutation Intelligence & Test Synthesis (`tracelens.mutation`, `tracelens.synthesis`)

### Goals
Perform diff- and impact-scoped AST mutation testing with subprocess-isolated per-test coverage attribution, accurate kill/crash separation, semantic equivalence filtering, and closed-loop witness test synthesis.

### Module Interfaces
- `mutation/operators.py`: `SiteRecord`, `OP_SWAP`, `find_sites`, `find_site_records`, `get_site_metadata`, `make_mutant`, `check_mutant_equivalence`, `filter_equivalent_mutants`.
- `mutation/coverage.py`: `build_coverage`, `build_coverage_details` (auto-detecting `unittest` vs `pytest` and mapping `(file, lineno) -> covering_tests` + `import_time` sites).
- `mutation/runner.py`: `run_mutants`, `compute_mutation_score` -> `list[MutationResult]`.
- `synthesis/test_synth.py`: `SynthesizedTest`, `synthesize_tests_from_mutations`, `synthesize_regression_tests_from_verdicts`, `synthesize_targeted_mutants_from_witness`, `render_test_file`.

### Invariants
- Multiline `# pragma: no mutate` suppresses any site whose `[lineno, end_lineno]` span intersects a pragma line.
- `make_mutant()` verifies AST node index, kind, span, and original source segment before mutating, and validates via `compile(mut_src, "<mutant>", "exec")`.
- `_classify_failure()` strictly separates verified assertion failures (`MutantStatus.KILLED`) from collection errors and unhandled runtime crashes (`MutantStatus.CRASHED`).
- Equivalent mutants are marked `MutantStatus.EQUIVALENT` only when Department B proves `VerdictStatus.EQUIVALENT`.
- `SynthesizedTest` sets `verified_passes_original` and `verified_kills_mutant` only after executing the generated test in isolated temporary copies of original and mutated/prior code.

### Failure Modes & Mitigations
- **Baseline suite fails during coverage**: Raises `RuntimeError`; `run_investigation()` records `baseline_tests_failed=True` and treats baseline failure as a corroboration signal rather than running mutants on broken tests.
- **Unisolated workdir mutation**: Mutants execute in copied temporary workdirs, never mutating the user's live workspace.

### Verification Plan
- `tests/test_dept_d_mutation.py`: new operators (`slice_*`, `stmt_swap`, `col_empty`, `branch_true/false`, `break_continue`), kill vs crash classification, equivalent mutant exclusion scoring, and closed-loop synthesis for functions and classes.

---

## Department E — Historical Intelligence (`tracelens.history_intel`)

### Goals
Analyze semantic behaviour across Git commit pairs, multi-commit symbol timelines (including file/symbol renames), and binary-search regression localization.

### Module Interfaces
- `commits.py`: `HistoricalExpressionDiff`, `analyze_commit_diff(repo_root, base, head, src=".")`.
- `evolution.py`: `SymbolEvolutionStep`, `SymbolEvolutionTimeline`, `track_symbol_evolution`.
- `bisect.py`: `BisectStep`, `SemanticBisectResult`, `semantic_bisect(..., full_dag=False, ...)`.

### Invariants
- Every `HistoricalExpressionDiff` checks `_verify_span_in_diff()` against parsed Git hunks before flagging `diff_verified=True` and `regression_candidates`.
- `track_symbol_evolution()` tracks renames via `changed_renames()` + `diff_source_trees()` and re-verifies divergent witnesses via `replay_function_in_subprocess()`.
- `semantic_bisect()` supports `--first-parent` (default) and `--topo-order` (`full_dag=True`), recording `ambiguous_commits` on `UNSUPPORTED`/`UNKNOWN`/`ERROR` probes and verifying the final commit witness against snapshot sources (`witness_snapshot_verified`).

### Failure Modes & Mitigations
- **Unverified or missing commit objects / syntax errors**: Handled gracefully per step, marking `ambiguous_commits` or `unverified_change` rather than crashing or fabricating witnesses.

### Verification Plan
- `tests/test_dept_e_history.py`: rename tracking across commits, `track_symbol_evolution`, `full_dag` vs first-parent bisect, and regression candidate witness replay.

---

## Department F & Central Integration (`tracelens.correlation`, `tracelens.reporting`, `tracelens.investigate`)

### Goals
Unify A–E into an integrity-hashed `InvestigationResult` with a typed provenance `EvidenceGraph`, contradiction detection, strict non-conflation classification, and multi-format reports.

### Module Interfaces
- `correlation/graph.py`: `EvidenceGraph`, `redact_preserving_schema`, `build_evidence_graph`, `detect_contradictions`, `build_timeline`.
- `correlation/correlator.py`: `build_correlated_report` -> `CorrelatedReport`.
- `correlation/refactor.py`: `RefactorVerificationItem`, `verify_refactor`.
- `reporting/html_report.py`: `render_html_report` (interactive Behavioural Time-Machine HTML with XSS-safe escaping and embedded JSON).
- `reporting/pdf_report.py`: `render_pdf_report` (`fpdf2` extractable PDF with `_pdf_safe` Latin-1 normalization).
- `reporting/sarif.py`: `render_sarif` (SARIF v2.1.0 with `relatedLocations` and epistemic properties).
- `investigate.py`: `run_investigation` -> `InvestigationResult` (`INVESTIGATION_SCHEMA_VERSION = "2.0.0"`).

### Invariants
- Cross-department edges in `build_evidence_graph()` require normalized file + symbol/span provenance (never matching bare function names across different files).
- `detect_contradictions()` surfaces conflicts such as `EQUIVALENT` vs runtime regression, `EQUIVALENT` vs surviving diverging mutant, incomplete runtime vs clean claims, and `analyze_commit_diff` vs `verify_refactor` disagreement.
- `_compute_classification_summary()` enforces strict separation of `equivalent_refactor`, `confirmed_regression`, `intentional_change`, `unresolved_behavioural_difference`, `test_gap`, and `unknown_unsupported`.

### Verification Plan
- `tests/test_dept_f_reporting.py`, `tests/test_end_to_end_v2.py`, `tests/test_security_v2.py`, `tests/test_contracts_v2.py`: full A–F investigation orchestration, contradiction detection, HTML/PDF/SARIF escaping & redaction, and read-only AST-only default enforcement.
