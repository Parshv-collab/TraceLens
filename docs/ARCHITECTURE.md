# TraceLens-Platform v2: Architecture & Interfaces

## 1. Package Layout

```text
src/tracelens/
├── __init__.py            # Exports SCHEMA_VERSION, PLATFORM_VERSION, INVESTIGATION_SCHEMA_VERSION, run_investigation
├── __main__.py            # Module entrypoint (`python -m tracelens`)
├── cli.py                 # 11-subcommand CLI (`tracelens`)
├── contracts.py           # Versioned frozen dataclasses & enums (`1.0.0` / `2.0.0`)
├── security.py            # ExecutionPolicy, RedactionPolicy, ResourceLimits, path/ref validators, SHA-256 provenance
├── logging_config.py      # RedactingFilter & configure_logging()
├── investigate.py         # Central A–F orchestrator (`run_investigation()`)
├── source/                # Dept A: discovery, incremental SHA-256 cache, git scoping, AST diff, project/impact graph
├── semantic/              # Dept B: grammar, AST normalizer, expression engine, function lift, CFG, Z3/boundary solver, replay
├── runtime/               # Dept C: isolated sys.settrace tracer, append-only history, run comparison, domain miner
├── mutation/              # Dept D: AST operators, subprocess coverage attribution, mutant runner & scoring
├── synthesis/             # Closed-loop witness-to-test synthesis (`pytest` & `unittest`)
├── history_intel/         # Dept E: commit semantic diff, multi-commit symbol evolution, semantic git bisect
├── correlation/           # Dept F: provenance EvidenceGraph, contradiction/timeline builder, CorrelatedReport, refactor verifier
└── reporting/             # HTML Behavioural Time-Machine, extractable PDF (`fpdf2`), SARIF v2.1.0
```

---

## 2. Core Contracts & Schema Versioning (`tracelens.contracts`)

| Constant / Type | Value / Purpose |
|---|---|
| `SCHEMA_VERSION` | `"1.0.0"` — used by `ProvenanceManifest`, `SourceChangeSet`, `SemanticVerdict`, `ExecutionRecord`, `CorrelatedReport`, and source cache payloads. |
| `INVESTIGATION_SCHEMA_VERSION` | `"2.0.0"` — used by `InvestigationResult`. |
| `PLATFORM_VERSION` | `"0.1.0"` |
| `VerdictStatus` | `EQUIVALENT`, `DIFFERENT`, `UNKNOWN`, `UNSUPPORTED`, `ERROR` |
| `MutantStatus` | `killed`, `survived`, `crashed`, `timeout`, `uncovered`, `unsupported`, `equivalent` |
| `EvidenceKind` | `VERIFIED_OBSERVATION`, `SOLVER_RESULT`, `HYPOTHESIS`, `RECOMMENDATION` |
| `EpistemicStatus` | `directly_observed`, `solver_derived`, `independently_verified`, `correlated`, `hypothesis`, `recommendation`, `unknown_unsupported` |

### Key Frozen Dataclasses
- **Provenance & Source**: `ProvenanceManifest`, `AstSpan`, `FileChangeSummary`, `SourceChangeSet`
- **Semantics**: `DomainAssumption`, `ReplayOutcome`, `SemanticVerdict` (with `domain_summary`, `path_count`, `exceptions_modelled`, `evidence_id`)
- **Runtime**: `ExecutionRecord` (v1 fields + `duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`)
- **Mutation**: `MutationSite`, `MutationResult` (with `explanation`, `equivalent_reason`, `duration_ms`, `evidence_id`)
- **Correlation & Investigation**: `EvidenceNode`, `EvidenceEdge`, `Contradiction`, `TimelineEntry`, `CorrelatedFinding`, `CorrelatedReport`, `InvestigationResult`

---

## 3. Subsystem Interfaces

### Department A: `tracelens.source`
- `discovery.py`: `discover_project(project_dir, changed_map=None) -> SourceChangeSet`, `extract_ast_spans()`, `iter_project_python_files()`.
- `cache.py`: `discover_project_incremental()` persists `.tracelens/cache/source_index.json` keyed by `rel_path`, `sha256`, and `SCHEMA_VERSION`; `load_source_cache()` / `save_source_cache()`.
- `git_scope.py`: `changed_lines(..., include_deletions=False, detect_renames=False)`, `changed_renames()`, `get_raw_diff()`, `get_file_at_revision()`, `get_commit_metadata()`, `is_test_file()`.
- `ast_diff.py`: `diff_ast_sources()`, `diff_source_trees()` -> `AstFileDiff`, `AstNodeEdit` (detects `added`, `removed`, `renamed`, `moved`, `signature_changed`, `body_modified`).
- `graph.py`: `build_project_graph() -> ProjectGraph` (`SymbolInfo`, imports, inheritance `class_bases`, conservative `call_edges`), `compute_change_impact() -> ChangeImpact`.

### Department B: `tracelens.semantic`
- `grammar.py`: `validate_expression()`, `validate_expr_node()`, `is_str_container_enabled()`.
- `normalize.py`: `normalize_expression()` (sound semantics-preserving AST canonicalization).
- `engine.py`: `compare_expressions(expr_old, expr_new, assumptions=None) -> SemanticVerdict`.
- `function_lift.py`: `lift_function()`, `compare_functions()` (pure lifting with automatic fallback to CFG lifting).
- `cfg.py`: `lift_function_cfg() -> CfgComparisonPlan`, `compare_functions_cfg()` (branching, bounded loops, `try/except`/`raise`, `self.attr` method lifting, `str`/container operations).
- `solver.py`: `solve_equivalence()`, `eval_python_ast()`, `ast_to_z3()`, `build_z3_vars()` (`normalized-ast`, `z3` / `z3-cfg`, `builtin-const`, `builtin-exhaustive`, `builtin-boundary`, `cfg-normalized`, `cfg-exhaustive`, `cfg-boundary`, `cfg-probe`).
- `replay.py`: `SAFE_REPLAY_BUILTINS`, `replay_in_subprocess()`, `replay_function_in_subprocess()` -> `ReplayOutcome`.

### Department C: `tracelens.runtime`
- `tracer.py`: `run_traced(project_dir, entry=None, args=None, env_overrides=None, interactive=False, limits=None, redaction=None, fingerprint="", trace_threads=True, trace_lines=False, ...) -> ExecutionRecord`.
- `history.py`: `save_run()` (append-only `.tracelens/runs/run-NNNN.json` with SHA-256 provenance), `load_runs()`, `execution_record_from_dict()`.
- `compare.py`: `compare_runs(previous_run, current_run, structural_diff=None)` -> structured diff with `labels`, `sections` (`change`, `evidence`, `consequence`), `performance_delta`, `state_transition_diffs`, and `completeness_caveats`.
- `domain_miner.py`: `mine_domain_observations()`, `mine_domain_assumptions()`, `mine_project_domains()`.

### Department D: `tracelens.mutation` & `tracelens.synthesis`
- `mutation/operators.py`: `find_sites()`, `find_site_records()`, `get_site_metadata()`, `make_mutant()`, `check_mutant_equivalence()`, `filter_equivalent_mutants()`.
- `mutation/coverage.py`: `build_coverage()`, `build_coverage_details()` (subprocess `sys.settrace` per-test attribution for `unittest` and `pytest`).
- `mutation/runner.py`: `run_mutants()`, `compute_mutation_score()`.
- `synthesis/test_synth.py`: `synthesize_tests_from_mutations()`, `synthesize_regression_tests_from_verdicts()`, `synthesize_targeted_mutants_from_witness()`, `render_test_file()`.

### Department E: `tracelens.history_intel`
- `commits.py`: `analyze_commit_diff()` -> `expression_diffs` (`HistoricalExpressionDiff`), `regression_candidates`, `all_changed_files`, `head_metadata`.
- `evolution.py`: `track_symbol_evolution()` -> `SymbolEvolutionTimeline` of `SymbolEvolutionStep` across renames and intermediate commits.
- `bisect.py`: `semantic_bisect(repo_root, good_rev, bad_rev, rel_path, func_name, assumptions=None, full_dag=False, ...)` -> `SemanticBisectResult`.

### Department F: `tracelens.correlation` & `tracelens.reporting`
- `correlation/graph.py`: `build_evidence_graph() -> EvidenceGraph`, `detect_contradictions()`, `build_timeline()`, `redact_preserving_schema()`.
- `correlation/correlator.py`: `build_correlated_report()` -> `CorrelatedReport`.
- `correlation/refactor.py`: `verify_refactor()` -> `list[RefactorVerificationItem]`.
- `reporting/`: `render_html_report()`, `render_pdf_report()`, `render_sarif()`.

---

## 4. Bidirectional Evidence Graph & Central Orchestrator (`investigate.py`)

`run_investigation()` executes an AST-only-by-default (`ExecutionPolicy.allow_execution = False`) workflow unless `run_runtime`, `run_mutation`, or `synth_tests` is requested:

```text
  [Dept A: Source, AST Diff, ProjectGraph, ChangeImpact]
        │  ▲
        ▼  │ (graph/span anchors & rename map)
  [Dept E: Commit Diff, Symbol Evolution, Optional Bisect] ──► [Dept B: Semantic / CFG / Z3 + Replay]
        ▲                                                            │          │
        │ (mined DomainAssumption)                                   ▼          ▼
  [Dept C: Stored Runs / Opt-in Tracer + Domain Miner]       [Dept D: Mutants] [Test Synthesis]
        │                                                            │          │
        └──────────────────────────┬─────────────────────────────────┴──────────┘
                                   ▼
        [Dept F: EvidenceGraph (Nodes, Provenance Edges, Contradictions, Timeline)]
                                   │
                                   ▼
        [Non-Conflation Classifier + CorrelatedReport + InvestigationResult (2.0.0)]
                                   │
                    ┌──────────────┼──────────────┐
                    ▼              ▼              ▼
                 HTML-TM          PDF           SARIF
```

### Provenance Linking Rules in `EvidenceGraph`
- Edges carry explicit `relation` (`models`, `observed_in`, `reproduces`, `tests`, `introduces`, `verifies`, `contradicts`) and `justification`.
- Linking matches normalized `file` + `symbol` (via `_symbols_match` with optional `allow_method_co_name=True` only when files already match) or `file` + AST span/line containment. It **never** links unrelated files solely by bare function name.

---

## 5. Security Architecture (`tracelens.security`)

- `ExecutionPolicy`: Distinguishes AST-only static inspection (`allow_execution=False`) from opt-in execution (`allow_runtime_tracing`, `allow_mutation_execution`, `allow_replay_builtins`) and enforces `sandbox_claim == "isolation_only_not_security_sandbox"`.
- `ResourceLimits`: `timeout_s=30.0`, `max_events=2000`, `max_memory_mb=512`, `max_output_bytes=262144` plus `make_posix_rlimit_preexec()`.
- `RedactionPolicy` & `redact_preserving_schema`: Scrubs `DEFAULT_SECRET_NAME_WORDS` and `DEFAULT_SECRET_PATTERNS`, filters child environments via `DEFAULT_ENV_ALLOWLIST`, and preserves structural keys (`author_date`, `symbols`, `var_types`, etc.).
- Path & Git Safety: `safe_resolve_under()`, `validate_git_ref()`, `validate_rel_path()`, and CLI `_validate_output_path()`.
- Integrity: `sha256_bytes()`, `sha256_text()`, `sha256_json()`, and `build_provenance()`.
