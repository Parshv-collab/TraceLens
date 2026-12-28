# TraceLens-Platform v2: Architecture Assessment

## 1. Executive Summary

TraceLens-Platform v2 integrates two distinct baseline codebases—**TraceLens** (runtime `sys.settrace` execution tracing and comparison) and **MutaSnap** (diff-scoped AST mutation testing)—with a precision semantic engine, historical Git intelligence, closed-loop test synthesis, and cross-system evidence correlation under one unified, typed Python architecture (`tracelens`, `PLATFORM_VERSION = "0.1.0"`).

Across v1 to v2, the platform evolved from a pipeline of loosely coupled departmental utilities (`CorrelatedReport`, `SCHEMA_VERSION = "1.0.0"`) into an integrated, bidirectional **Program Behaviour Intelligence** system anchored by a central orchestrator (`run_investigation` in `tracelens.investigate`) producing `InvestigationResult` (`INVESTIGATION_SCHEMA_VERSION = "2.0.0"`), a provenance-backed `EvidenceGraph`, explicit non-conflation classification, and AST-only-by-default `ExecutionPolicy` enforcement.

---

## 2. Subsystem & Contract Architecture

### 2.1 Versioned, Immutable Data Contracts (`tracelens.contracts`)
All subsystem boundaries exchange frozen dataclasses serialized via `_dataclass_to_dict` / `_serialize_value`:
- **Versioning**: `SCHEMA_VERSION = "1.0.0"` (core subsystem records and `CorrelatedReport`) and `INVESTIGATION_SCHEMA_VERSION = "2.0.0"` (`InvestigationResult`).
- **Department A**: `AstSpan`, `FileChangeSummary`, `SourceChangeSet` (plus `SymbolInfo`, `ProjectGraph`, `ChangeImpact`, `AstNodeEdit`, `AstFileDiff` in `source/`).
- **Department B**: `DomainAssumption`, `ReplayOutcome`, `SemanticVerdict` with 5-way `VerdictStatus` (`EQUIVALENT`, `DIFFERENT`, `UNKNOWN`, `UNSUPPORTED`, `ERROR`).
- **Department C**: `ExecutionRecord` (additive v2 telemetry: `duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`), paired with `ProvenanceManifest`.
- **Department D**: `MutationSite`, `MutationResult` with 7-way `MutantStatus` (`killed`, `survived`, `crashed`, `timeout`, `uncovered`, `unsupported`, `equivalent`).
- **Department F & Central Integration**: `EvidenceNode`, `EvidenceEdge`, `Contradiction`, `TimelineEntry`, `CorrelatedFinding`, `CorrelatedReport`, and `InvestigationResult`.

### 2.2 Bidirectional Cross-Department Data Flows
Rather than a purely linear pipeline, v2 establishes explicit feedback loops orchestrated in `run_investigation()`:
1. **A -> C/E/D (Structural Scoping)**: `changed_lines` (with `include_deletions=True` and `detect_renames=True`), `changed_renames`, `diff_source_trees`, and `build_project_graph` + `compute_change_impact` scope mutation targets, history extraction, and runtime structural diffs beyond raw line numbers.
2. **C -> B/E/F (Runtime-Guided Domain Mining)**: `mine_domain_assumptions()` converts recorded `var_snapshots`, `state_transitions`, and `type_observations` into `DomainAssumption` objects (`var_types`, `int_bounds`, `str_max_len`, `container_max_len`, `allow_str_container`), refining `UNKNOWN`/`UNSUPPORTED` commit verdicts via `compare_functions()` and `verify_refactor()`.
3. **B -> D (Semantic Equivalence Filtering & Witness Explanation)**: `check_mutant_equivalence()` and `filter_equivalent_mutants()` invoke `compare_functions()` / `compare_expressions()` to classify provably equivalent mutants (`MutantStatus.EQUIVALENT`) without guessing, and attach verified distinguishing witnesses to surviving mutants.
4. **B & D -> Synthesis (Closed-Loop Verification)**: `synthesize_tests_from_mutations()` and `synthesize_regression_tests_from_verdicts()` generate `pytest` or `unittest` tests from verified witnesses and validate them in isolated subprocesses (`verified_passes_original` and `verified_kills_mutant`).
5. **A–E -> F (Provenance Graph, Contradiction Detection & Non-Conflation)**: `build_evidence_graph()` connects `EvidenceNode` items using strict file+symbol or file+span provenance (never bare function-name matching across unrelated files), computes `detect_contradictions()`, builds `TimelineEntry` sequences, and runs `_compute_classification_summary()` + `verify_refactor()`.

---

## 3. Epistemic Discipline & Non-Conflation Assessment

A central architectural strength of TraceLens v2 is that it separates **proven facts**, **solver derivations**, **cross-system correlations**, **hypotheses**, and **gaps**:
1. **No Unverified Counterexamples**: `compare_expressions()`, `compare_functions()`, and `compare_functions_cfg()` never emit `VerdictStatus.DIFFERENT` from a solver model alone; an independent subprocess Python replay (`replay_in_subprocess` / `replay_function_in_subprocess`) must confirm outcome divergence (distinguishing `bool` vs `int` and exception types/messages).
2. **Honest Boundedness**: Bounded or truncated domains without an unbounded Z3 proof and without `bounded_exhaustive=True` downgrade to `VerdictStatus.UNKNOWN` (same for loops hitting `max_loop_iterations` without proven bounds).
3. **7-Way Epistemic Tagging**: `EpistemicStatus` (`directly_observed`, `solver_derived`, `independently_verified`, `correlated`, `hypothesis`, `recommendation`, `unknown_unsupported`) complements the 4-way `EvidenceKind` (`VERIFIED_OBSERVATION`, `SOLVER_RESULT`, `HYPOTHESIS`, `RECOMMENDATION`).
4. **Non-Conflation of Behavioural Difference vs. Bug**: In `investigate._compute_classification_summary()`, a `VerdictStatus.DIFFERENT` finding with a verified witness is classified into:
   - `confirmed_regression` only when corroborated by a direct runtime failure/exception on the altered symbol, a surviving semantic-diverging mutant on the altered span, or a failing baseline test suite;
   - `intentional_change` when covered by passing tests without runtime regression or surviving boundary mutants (never claimed in AST-only mode without executed tests);
   - `unresolved_behavioural_difference` when lacking corroboration—never silently labelled a bug.
5. **Mutation Score Integrity**: `compute_mutation_score()` keeps `assertion_killed_score` (verified assertion failures only) separate from `crashed`, `timeout`, `equivalent`, `uncovered`, and `non_passing_rate`.

---

## 4. Security Boundaries & Trust Assessment

- **AST-Only Default**: `ExecutionPolicy` defaults to `allow_execution=False`, `allow_runtime_tracing=False`, `allow_mutation_execution=False`, and `allow_replay_builtins=False`. In `run_investigation()`, target execution requires explicit opt-in (`run_runtime=True`, `run_mutation=True`, `synth_tests=True`) and is blocked if a passed `ExecutionPolicy` forbids execution.
- **Explicit Non-Sandbox Contract**: `ExecutionPolicy.sandbox_claim` is strictly validated at `__post_init__` to equal `"isolation_only_not_security_sandbox"`, documenting that subprocess execution with `ResourceLimits` (timeouts, `RLIMIT_AS`, `RLIMIT_CPU`, `max_events`, `max_output_bytes`) bounds resources rather than providing an OS security sandbox.
- **Input & Path Hardening**: `validate_git_ref()`, `validate_rel_path()`, `safe_resolve_under()`, and CLI `_validate_output_path()` prevent flag injection, NUL/control characters, directory traversal, and escaping symlinks.
- **Secret Redaction & Schema Preservation**: `RedactionPolicy` filters child environments (`DEFAULT_ENV_ALLOWLIST`), suppresses credential-named locals, scrubs token regexes, and `redact_preserving_schema()` ensures structural map keys (e.g., `author_date`, `symbols`, `var_types`) are not corruptly replaced while sensitive payload keys are redacted.
- **Resilient Persistence**: Both `load_source_cache()` and `load_runs()` tolerate corrupt JSON, schema mismatches, or partial files gracefully without crashing investigations.

---

## 5. v1 -> v2 Evolution Summary

| Dimension | v1 Baseline | v2 Platform |
|---|---|---|
| **Orchestration** | Independent CLI subcommands + `build_correlated_report()` | Central `run_investigation()` returning `InvestigationResult` (`2.0.0`) |
| **Source Analysis (A)** | Line-level `discover_project()` + `changed_lines()` | Incremental SHA-256 cache (`cache.py`), AST structural diff/moves (`ast_diff.py`), cross-file symbol/call/impact graph (`graph.py`), rename detection |
| **Semantic Engine (B)** | Pure `int`/`bool`/`None` expressions & straight-line `if/else` functions | CFG path lifting (`cfg.py`), bounded loops, `try/except`/`raise`, `str` & container subset (`allow_str_container`), class method `self.attr` lifting, `SAFE_REPLAY_BUILTINS` |
| **Runtime Tracing (C)** | Functions, call edges, `var_snapshots`, exceptions | Added `duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`, backwards-compatible `execution_record_from_dict()` |
| **Mutation & Synth (D)** | Core AST operators, subprocess coverage, `unittest`/`pytest` synth | Expanded operators (`slice_*`, `stmt_swap`, `col_empty`, `branch_true/false`, `break_continue`), semantic equivalence filtering, class/method synthesis |
| **History Intel (E)** | Commit diff + `--first-parent` bisect | Multi-commit `track_symbol_evolution()`, optional `full_dag=True` bisect with snapshot replay verification, diff-verified hunks |
| **Correlation & Reporting (F)** | 4-way `EvidenceKind`, HTML/PDF/SARIF | Bidirectional `EvidenceGraph`, `Contradiction` detection, `TimelineEntry`, 7-way `EpistemicStatus`, non-conflation classifier, interactive HTML filters & provenance SVG |
