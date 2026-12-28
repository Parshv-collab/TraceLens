# TraceLens Platform Implementation Roadmap

## Phase 0 — Baseline, Contracts & Security Foundation (Implemented)
- Immutable baseline provenance for `Sprint` (`7e26f81`) and `Sprint_new` (`8597fa8`).
- Versioned frozen dataclasses in `tracelens/contracts.py` (`SCHEMA_VERSION = "1.0.0"`).
- `tracelens/security.py` (SHA-256 integrity, `ProvenanceManifest`, `RedactionPolicy`, `ResourceLimits`, `safe_resolve_under`).
- `tracelens/logging_config.py` (redacting log filter).

## Phase 1 — Precision Semantic Engine (Implemented)
- Explicit grammar validator (`semantic/grammar.py`) for `int`, `bool`, `None` expressions.
- Semantics-preserving normalizer (`semantic/normalize.py`) and normalized-AST equivalence check (`semantic/engine.py`).
- Function-level CFG-to-symbolic lifting (`semantic/function_lift.py`) for sequential, `if/elif/else`, local assignments, and `return`.
- Dual-backend solver (`semantic/solver.py`: built-in boundary/exhaustive solver + `z3-solver` backend).
- Isolated subprocess Python replay verifier (`semantic/replay.py`).
- Honest 5-way verdicts (`EQUIVALENT`, `DIFFERENT`, `UNKNOWN`, `UNSUPPORTED`, `ERROR`).

## Phase 2 — Source, Runtime & Mutation Intelligence (Implemented)
- `source/discovery.py` + `source/git_scope.py`: SHA-256 fingerprinting, AST span extraction, `git diff -U0` & commit-range scoping (including `include_deletions=True` for revision diffs).
- `runtime/tracer.py` + `runtime/history.py` + `runtime/compare.py` + `runtime/domain_miner.py`: subprocess `sys.settrace` + `threading.settrace`, `RedactionPolicy`, `ResourceLimits`, append-only history, and runtime-guided domain mining.
- `mutation/operators.py` + `mutation/coverage.py` + `mutation/runner.py`: subprocess coverage for both `unittest` and `pytest`, multiline `# pragma: no mutate` fix, semantic witness integration, and accurate `killed`/`crashed`/`timeout`/`survived`/`uncovered`/`unsupported` classification.

## Phase 3 — Historical, Synthesis, Correlation & UX Reporting (Implemented)
- `history_intel/commits.py` + `history_intel/bisect.py`: commit-to-commit semantic diffing and binary-search semantic `git bisect`.
- `synthesis/test_synth.py`: closed-loop regression/mutant-killing test synthesis and verification (`pytest` & `unittest`).
- `correlation/correlator.py` + `correlation/refactor.py`: unified `CorrelatedReport` (`VERIFIED_OBSERVATION`, `SOLVER_RESULT`, `HYPOTHESIS`, `RECOMMENDATION`) and AI refactor verifier.
- `reporting/html_report.py` + `reporting/sarif.py` + `reporting/pdf_report.py`: self-contained HTML Time-Machine, SARIF v2.1.0, and extractable PDF reports, plus human-readable CLI output.

## Phase 4 — Deep Program Behaviour Intelligence v2 (Implemented)
- **Central Integration (`investigate.py`) & Contracts (`2.0.0`)**: Added `run_investigation()` returning `InvestigationResult` (`INVESTIGATION_SCHEMA_VERSION = "2.0.0"`), bidirectional `EvidenceGraph` (`EvidenceNode`, `EvidenceEdge`, `Contradiction`, `TimelineEntry`), 7-way `EpistemicStatus`, explicit non-conflation classifier, and AST-only-by-default `ExecutionPolicy` (`isolation_only_not_security_sandbox`).
- **Department A Expansion**: Added incremental SHA-256 + schema-versioned AST cache (`source/cache.py`), structural AST diff & cross-file move detection (`source/ast_diff.py`), cross-file symbol/call/inheritance & transitive impact graph (`source/graph.py`), and `git diff -M` rename detection (`changed_renames`).
- **Department B Expansion**: Added `semantic/cfg.py` supporting bounded `for`/`while` loops (`max_loop_iterations`), `raise` and `try/except` (`SUPPORTED_EXCEPTION_TYPES`), `self.attr` method lifting, and opt-in `str`/container semantics (`allow_str_container`, `len`, `in`/`not in`, slicing, and safe `str`/`dict` methods) with `SAFE_REPLAY_BUILTINS` and Hypothesis differential fuzzing (`tests/test_verification_differential.py`).
- **Department C Expansion**: Added additive v2 telemetry (`duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`), backwards-compatible `execution_record_from_dict()`, completeness caveats in `compare_runs()`, and extended `str`/container domain mining.
- **Department D & Synthesis Expansion**: Added `slice_*`, `stmt_swap`, `col_empty`, `branch_true`/`branch_false`, `break_continue` operators, `MutantStatus.EQUIVALENT` filtering via Dept B, and class/method closed-loop test synthesis (`synthesize_regression_tests_from_verdicts`, `synthesize_targeted_mutants_from_witness`).
- **Department E Expansion**: Added `history_intel/evolution.py` (`track_symbol_evolution` across renames and churn) and `full_dag=True` merge-branch bisection with snapshot witness verification in `history_intel/bisect.py`.
- **Department F & Security Hardening**: Added provenance-backed graph linking, contradiction detection, HTML interactive epistemic/department filters + provenance SVG, `validate_git_ref`/`validate_rel_path`, `redact_preserving_schema`, and output-path symlink checks.

## Phase 5+ — Future Engineering Items (Aligned with Remaining Limitations)
1. **Formatting-Preserving Mutation via `libcst`**: Add an optional `libcst` adapter in `mutation/operators.py` so generated mutant patches preserve comments, docstrings, and whitespace formatting cleanly.
2. **Interprocedural, Async & Generator Semantic Lifting**: Extend `semantic/cfg.py` beyond single-function/method pure lifting to bounded helper-call inlining, `async def` / `await` flows, and `self` attribute mutation tracking.
3. **Z3-Native Python Floor Division & Modulo Modeling**: Model Python's floor-towards-negative-infinity `//` and `%` semantics in `semantic/solver.py` (`ast_to_z3`) so Z3 no longer needs to defer `FloorDiv`/`Mod` to `builtin-boundary`.
4. **Floating-Point & Custom Object Semantic Approximation**: Add IEEE-754 float handling (`z3.FP`) and lightweight dataclass/attr symbolic summaries in `semantic/grammar.py` and `runtime/domain_miner.py`.
5. **Container / MicroVM Isolation Adapter**: Provide an optional runner backend for `ExecutionPolicy` executing untrusted target suites and traces inside rootless containers or microVMs rather than host subprocesses alone.
6. **Persistent Cross-Commit Investigation Store**: Add incremental caching of `InvestigationResult` snapshots and baseline timelines to accelerate large monorepo CI runs.
