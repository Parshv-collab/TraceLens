# TraceLens-Platform v2 — Programme Completion Report

## 1. Executive Summary & Platform Status

**TraceLens-Platform v2** (`/home/parshv-chandaria/Documents/TraceLens-Platform`, `platform_version=0.1.0`, `SCHEMA_VERSION=1.0.0`, `INVESTIGATION_SCHEMA_VERSION=2.0.0`) is complete, integrated across all six analytical departments (**Departments A–F**), and verified across **162** tests in **15** test files, 3-tier `OrderFlow` scale benchmarks, `TraceLens-RealWorld-Lab` (`c727cc5`), and **5** read-only external open-source repositories (`pallets/click`, `pytest-dev/pluggy`, `bottlepy/bottle`, `pallets/markupsafe`, `pallets/itsdangerous`) with **`0` false positives**.

### R1–R5 Programme Compliance Matrix

| Requirement | Scope | Compliance Status & Evidence |
|---|---|---|
| **R1 — Foundations & Contracts** | Frozen versioned contracts (`contracts.py`), `ExecutionPolicy` (`allow_execution=False` default, `sandbox_claim="isolation_only_not_security_sandbox"`), `RedactionPolicy`, `safe_resolve_under()`, `validate_git_ref()`, `validate_rel_path()` | **Complete** (`test_contracts_v2.py`: 5, `test_security_v2.py`: 54, `test_security.py`: 6) |
| **R2 — Core Subsystems (Depts A–D)** | Structural AST diff & project graph & incremental cache (A); `str`/container & CFG/loop/`try-except`/class-method semantics + replay (B); per-thread tracing, line state transitions, `observed_vs_guaranteed`, extended domain miner (C); expanded mutation operators, strict crash/kill/timeout/equivalent separation, witness synthesis (D) | **Complete** (`test_dept_a_source.py`: 7, `test_dept_b_semantic.py`: 12, `test_dept_c_runtime.py`: 8, `test_dept_d_mutation.py`: 7) |
| **R3 — History, Correlation & Central Orchestrator (Depts E–F)** | Diff-verified commit diffs, full-DAG & ambiguous-commit bisect, multi-commit symbol evolution (E); provenance-backed evidence graph, 4-category contradiction detector, 7-way epistemic status, interactive zero-CDN HTML, extractable PDF, SARIF v2.1.0, `run_investigation()` + CLI `investigate` (F) | **Complete** (`test_dept_e_history.py`: 6, `test_dept_f_reporting.py`: 7, `test_end_to_end_v2.py`: 6) |
| **R4 — Independent Verification & Soundness Probes** | Differential testing against Python `eval()`, independent AST oracle, `discover_project()`, and `git show`; Hypothesis fuzzing; Z3 soundness probes (`IfExp`, `is`); adversarial XSS/traversal/git-ref/secret checks | **Complete** (`test_verification_differential.py`: 19; see [VERIFICATION_AND_SECURITY_V2.md](VERIFICATION_AND_SECURITY_V2.md)) |
| **R5 — Validation, Scale & Programme Reporting** | 3-tier `OrderFlow` scale benchmarks, 5 read-only external repos + `TraceLens-RealWorld-Lab` validation, zero new third-party dependencies, honest limitations & programme completion documentation | **Complete** ([EXTERNAL_VALIDATION_V2.md](EXTERNAL_VALIDATION_V2.md), [PERFORMANCE_RESULTS_V2.md](PERFORMANCE_RESULTS_V2.md), [KNOWN_LIMITATIONS_V2.md](KNOWN_LIMITATIONS_V2.md)) |

---

## 2. Protected Baseline & Repository Integrity

| Repository | Role | Verified HEAD | Working Tree Status |
|---|---|---|---|
| `/home/parshv-chandaria/Documents/Sprint` | Protected original `tracelens` baseline | `7e26f81` | **Clean** (unmodified) |
| `/home/parshv-chandaria/Documents/Sprint_new` | Protected original `mutasnap` baseline | `8597fa8` | **Clean** (unmodified) |
| `/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab` | Blind real-world `OrderFlow` validation lab | `c727cc5` | **Clean** (`git_clean_preserved: true`) |
| `/home/parshv-chandaria/Documents/TraceLens-Platform` | Unified v2 platform (v1 docs & artifacts preserved untouched) | N/A | **All v1 validation docs untouched** |

- **Dependency Footprint**: **0 new third-party dependencies** beyond `.venv` (`pyproject.toml` runtime `dependencies = []`; existing `.venv` optional/dev packages: `z3-solver==5.5.0.0`, `fpdf2==2.9.0`, `hypothesis==6.179.0`, `pytest==9.2.0`).

---

## 3. Complete Per-File Test Breakdown (162 Tests Across 15 Files)

Verified via `.venv/bin/pytest -q --collect-only` (`162 tests collected in 0.29s`):

| Test File | Test Count | Category / Milestone |
|---|---:|---|
| `tests/test_contracts_v2.py` | 5 | R1 — Version constants, frozen v2 contracts, JSON roundtrips |
| `tests/test_dept_a_source.py` | 7 | R2 — Dept A structural AST diff, project graph, incremental cache, git scope |
| `tests/test_dept_b_semantic.py` | 12 | R2 — Dept B `str`/container opt-in, CFG, loops, `try/except`, class methods, Z3 concurrency |
| `tests/test_dept_c_runtime.py` | 8 | R2 — Dept C multi-threaded tracing, line transitions, redaction, domain miner, v1/v2 history |
| `tests/test_dept_d_mutation.py` | 7 | R2 — Dept D operators, equivalent filtering, crash vs kill separation, synthesis |
| `tests/test_dept_e_history.py` | 6 | R3 — Dept E diff-verified commit diff, full-DAG bisect, symbol evolution, `OrderFlow` history |
| `tests/test_dept_f_reporting.py` | 7 | R3 — Dept F provenance graph, 4 contradiction categories, 7-way epistemic status, XSS/PDF/SARIF, schema-preserving redaction |
| `tests/test_end_to_end_v2.py` | 6 | R3 — Central `run_investigation()`, AST-only default, failing baseline suite, CLI `investigate` & all 11 subcommands, `OrderFlow` read-only E2E |
| `tests/test_hackathon_features.py` | 7 | v1 baseline — Function lifting, pytest mutation, domain mining, bisect, normalized-AST, `history-diff`, HTML/SARIF |
| `tests/test_integration.py` | 4 | v1 baseline — Runtime record/compare, unittest mutation, commit diff correlation, CLI `check-expr` |
| `tests/test_security.py` | 6 | v1 baseline — Redaction, logging filter, path traversal, git flag injection, replay isolation, provenance hash |
| `tests/test_security_v2.py` | 54 | R1 — Adversarial & Hypothesis property tests for `redact_structure`, `validate_git_ref`, `validate_rel_path`, `safe_resolve_under`, `ExecutionPolicy` |
| `tests/test_semantic.py` | 10 | v1 baseline — Core semantic equivalence, bounded ints, replay divergence, `and`/`or`, short-circuit, `None`/`is` |
| `tests/test_verification_differential.py` | 19 | R4 — Independent differential oracles, Hypothesis fuzzing, Z3 soundness probes, adversarial XSS/security/non-conflation checks |
| `tests/test_z3_and_pdf.py` | 4 | v1 baseline — Z3 unbounded equivalence/counterexamples, FloorDiv deferral, extractable PDF |
| **Total** | **162** | **15 test files** |

---

## 4. Department-by-Department Engineering Reports (A–F)

Each department below reports all eight required programme items: **(1) existing state**, **(2) identified limitations**, **(3) proposed changes**, **(4) implemented changes**, **(5) tests performed**, **(6) results**, **(7) remaining limitations**, and **(8) integration requirements**.

---

### Department A — Source & Change Intelligence (`src/tracelens/source/`)

1. **Existing State (v1)**:
   - `discovery.py` walked `.py` files, computed file SHA-256 fingerprints, and extracted flat `AstSpan` tuples from scratch on every call.
   - `git_scope.py` provided `changed_lines()` (with `include_deletions=True`) and `get_file_at_revision()` for line-level diff scoping.
2. **Identified Limitations**:
   - No structural AST diffing (positional/line shifts caused reordered or renamed functions to appear unrelated).
   - No project-wide symbol, import, inheritance, or call graph for transitive impact analysis (`affected_symbols`, `affected_tests`).
   - Full re-parsing of unchanged `.py` files on every run; no rename detection in `git diff -M` or commit metadata extraction.
3. **Proposed Changes**:
   - Add alpha-normalized structural AST diffing (`ast_diff.py`) supporting renames, moves, signature edits, body edits, and cross-file moves.
   - Build a static `ProjectGraph` and transitive `compute_change_impact()` engine (`graph.py`) resolving `src/` layouts, relative imports, MRO method lookup, and `self.attr` types.
   - Add a schema-versioned SHA-256 incremental cache (`cache.py`) and extend `git_scope.py` with rename detection, commit metadata, and raw diff retrieval.
4. **Implemented Changes**:
   - `src/tracelens/source/ast_diff.py`: `AstNodeEdit`, `AstFileDiff`, `diff_ast_sources()`, `diff_source_trees()` with `_AlphaNormalizer` and token-Jaccard similarity.
   - `src/tracelens/source/graph.py`: `SymbolInfo`, `ProjectGraph`, `ChangeImpact`, `build_project_graph()`, `compute_change_impact()`.
   - `src/tracelens/source/cache.py`: `discover_project_incremental()`, `load_source_cache()`, `save_source_cache()` under `.tracelens/cache/source_index.json` with atomic `os.replace` and symlink checks.
   - `src/tracelens/source/git_scope.py`: `parse_diff_renames()`, `changed_renames()`, `get_commit_metadata()`, `get_raw_diff()` hardened with `validate_git_ref()`, `validate_rel_path()`, `shell=False`, and `--`.
5. **Tests Performed**:
   - `tests/test_dept_a_source.py` (**7** tests) + **3** differential/property tests in `tests/test_verification_differential.py` + `scale_benchmarks_v2.json` 3-tier benchmarks.
6. **Results**:
   - Incremental cache delivered **`5.65x`** (Small), **`7.76x`** (Medium), and **`7.17x`** (Large) discovery speedups with identical `fingerprint` and `AstSpan` output across edits, deletions, and 4 corrupt-cache variants.
   - Project graph matched the independent recursive AST symbol oracle across `src/` and `tests/` layouts and scaled across 94 `.py` files in `145.00 ms` (`238` symbols, `159` call edges, `2,013.6 KB` peak).
   - Identified all `50` affected symbols across `OrderFlow` `c727cc5` (`src/orderflow/pricing.py` → `OrderService.place_order` + tests + tiers).
7. **Remaining Limitations**:
   - Static AST resolution cannot resolve dynamic `importlib`, `__getattr__`, runtime decorator wrapping, or `eval`/`exec` dispatch (marked `"unresolved"`).
   - `SyntaxError` files are preserved with `syntax_error` metadata and skipped during symbol/diff extraction.
8. **Integration Requirements**:
   - Exports `SourceChangeSet`, `ProjectGraph`, `ChangeImpact`, `diff_source_trees()` to `investigate.py` (central orchestrator), Dept C (`compare_runs(structural_diff=...)`), Dept D (impact-scoped mutant selection), Dept E (rename-aware diffs), and Dept F (`build_evidence_graph()`).

---

### Department B — Precision Semantic Intelligence (`src/tracelens/semantic/`)

1. **Existing State (v1)**:
   - `grammar.py`, `normalize.py`, `solver.py`, `engine.py`, `function_lift.py`, and `replay.py` handled sequential/`if-else` pure functions over `int`/`bool`/`None`, with Z3 + `builtin-boundary` + empty-builtins subprocess replay.
2. **Identified Limitations**:
   - `str`, `list`, `tuple`, `dict`, `set`, `len()`, and string/dict methods were all `UNSUPPORTED`.
   - Loops (`for`/`while`), `raise`, `try/except/finally`, `break`/`continue`, and class methods (`self.attr`) were all `UNSUPPORTED` in `function_lift.py`.
   - No explicit `domain_summary`, `path_count`, or `exceptions_modelled` metadata on `SemanticVerdict`, and Z3 lacked safeguards against mixed `bool`/`int` `IfExp` and integer `is` identity probes.
3. **Proposed Changes**:
   - Gate `str`/container semantics behind explicit `DomainAssumption` opt-in (`allow_str_container`, `var_types`, `modelled_domain`) with Z3 string theory (`Concat`, `Length`, `SubString`, `PrefixOf`, `SuffixOf`, `Contains`) and bounded Python evaluation.
   - Add CFG lifting (`cfg.py`) for `for`/`while` bounded unrolling (`max_loop_iterations`), `break`/`continue`, `raise`, `try/except/else/finally`, short-circuit left-to-right semantics, and `ClassDef` `self.attr` method lifting.
   - Harden `SAFE_REPLAY_BUILTINS` and typed JSON replay (`tuple`/`set`/`dict`) in `replay.py`, and fix Z3 soundness edge cases in `solver.py`.
4. **Implemented Changes**:
   - `src/tracelens/semantic/grammar.py`: Added `SUPPORTED_EXTENDED_CMPOPS`, `SUPPORTED_STR_CONTAINER_METHODS`, `is_str_container_enabled()`, and extended `validate_expr_node()`.
   - `src/tracelens/semantic/solver.py`: Extended `eval_python_ast()`, `candidate_values_for_var()`, and `ast_to_z3()` for `str`/containers; created fresh `z3.Context()` per solve for thread safety; fixed **2 Z3 soundness bugs** (mixed `bool`/`int` `IfExp` and non-singleton `is`/`is not` identity deferred from Z3 to Python evaluation).
   - `src/tracelens/semantic/cfg.py`: Implemented `CfgComparisonPlan`, `CfgPathOutcome`, `lift_function_cfg()`, and `compare_functions_cfg()` (never claiming `EQUIVALENT` when `bounded_by_loop_cap=True`).
   - `src/tracelens/semantic/function_lift.py` & `replay.py`: Integrated CFG fallback, `replay_function_in_subprocess()`, and `SAFE_REPLAY_BUILTINS` (blocking `__import__`, `open`, `eval`, `exec`, `getattr`, `compile`).
5. **Tests Performed**:
   - `tests/test_dept_b_semantic.py` (**12** tests) + **6** differential/Hypothesis/adversarial tests in `tests/test_verification_differential.py` + `tests/test_semantic.py` (**10** v1 tests) + `tests/test_z3_and_pdf.py` (**4** v1 tests).
6. **Results**:
   - Differential Hypothesis fuzzing (`80` `int/bool/None` examples + `60` `str/container` examples) matched real Python `eval()` 100%.
   - Adversarial Z3 probes (`True if x > 0 else 1` vs `1`, `x is 1000` vs `x == 1000`) passed without unsound `EQUIVALENT` verdicts.
   - `pallets/click` (`398f915..433aba8`) upgraded from `0` liftable functions in v1 to **`4` verified `EQUIVALENT_REFACTOR` methods** (`cfg-normalized`) with `0` false positives.
7. **Remaining Limitations**:
   - `FloorDiv`/`Mod`, floats, `self.attr` mutation, `self.method()` calls, variadic `*args`/`**kwargs`, generators, `async`/`await`, and unbounded loops (`bounded_by_loop_cap=True`) remain `UNKNOWN` or `UNSUPPORTED`.
   - Bounded exhaustive equivalence holds strictly over declared `DomainAssumption` bounds (`bounded_exhaustive=True`).
8. **Integration Requirements**:
   - Consumes mined `DomainAssumption` from Dept C; feeds `SemanticVerdict` (with `evidence_id`, `domain_summary`, `replay_outcome`) into Dept D (`check_mutant_equivalence`), Dept E (`analyze_commit_diff`, `semantic_bisect`, `track_symbol_evolution`), and Dept F (`build_evidence_graph`, `verify_refactor`).

---

### Department C — Runtime Intelligence (`src/tracelens/runtime/`)

1. **Existing State (v1)**:
   - `tracer.py` ran `sys.settrace` in a child subprocess with a shared call stack, primitive `var_snapshots`, and timeout/redaction support; `history.py`, `compare.py`, and `domain_miner.py` persisted runs, labeled differences, and mined basic `int`/`bool`/`none` types.
2. **Identified Limitations**:
   - Shared call stack corrupted caller→callee `call_edges` under multi-threading.
   - No line-level `state_transitions`, no `duration_ms` / `peak_memory_kb` / `threads_observed` / `missing_event_reasons`, and no explicit `observed_vs_guaranteed` caveats.
   - `domain_miner.py` lacked `str`, `list_int`, `tuple_int`, `dict_str_int`, `set_int`, and bound/length observations.
3. **Proposed Changes**:
   - Isolate per-thread call stacks via `threading.local()` with synchronized `threading.Lock()` aggregation and optional `trace_lines=True` bounded `state_transitions`.
   - Emit `missing_event_reasons` (`event_cap_reached_truncated`, `line_tracing_disabled`, `c_extension_frames_untraced`, `dynamic_code_frames_skipped`, `multi_thread_interleaving_possible`, `output_cap_reached_truncated`, `timed_out`) and `observed_vs_guaranteed` caveats.
   - Extend `domain_miner.py` for container/string types and length/integer bounds, and keep `history.py` backward compatible with v1 run JSON payloads.
4. **Implemented Changes**:
   - `src/tracelens/runtime/tracer.py`: `threading.local()` stacks, `_to_safe_structure()` (no `__repr__` side effects on custom objects), nested secret redaction in `var_snapshots` and `state_transitions`, `type_observations`, `tracemalloc` peak KB, `duration_ms`, `threads_observed`, and `missing_event_reasons`.
   - `src/tracelens/runtime/compare.py`: Metric/transition/structural diffs (`structural_diff` integration) + `observed_vs_guaranteed` caveat block (`claim_scope="observed_executions_only"`, `isolation_claim="isolation_only_not_security_sandbox"`).
   - `src/tracelens/runtime/domain_miner.py` & `history.py`: `mine_domain_observations()`, `mine_domain_assumptions()`, `execution_record_from_dict()` supporting v1 + v2 records.
5. **Tests Performed**:
   - `tests/test_dept_c_runtime.py` (**8** tests) + **3** adversarial/concurrency tests in `tests/test_verification_differential.py` + `tests/test_integration.py`.
6. **Results**:
   - Multi-threaded `threading.Barrier` tests recorded `threads_observed >= 4` with zero cross-thread edge leakage.
   - Adversarial secret injection (`sk-`, `ghp_`, `AKIA`, JWT, `Bearer`, `password`) across nested containers, exceptions, and logs was 100% scrubbed.
   - Corrupt, truncated, and timed-out runs cleanly produced `Insufficient evidence` and explicit caveats.
7. **Remaining Limitations**:
   - Observed executions never prove general program equivalence; C extensions and `<string>` dynamic frames are untraced; line tracing is opt-in (`trace_lines=False` default); subprocesses are `isolation_only_not_security_sandbox`.
8. **Integration Requirements**:
   - `ExecutionRecord` and `compare_runs()` feed Dept F's evidence graph and contradiction detector; `mine_domain_assumptions()` supplies refined `DomainAssumption` objects to Dept B, Dept D, and Dept E via `investigate.py`.

---

### Department D — Mutation Intelligence & Witness Synthesis (`src/tracelens/mutation/`, `src/tracelens/synthesis/`)

1. **Existing State (v1)**:
   - `operators.py`, `coverage.py`, `runner.py`, and `test_synth.py` supported basic operator/constant/return mutations, `unittest`/`pytest` coverage, and simple top-level witness test synthesis.
2. **Identified Limitations**:
   - Missing unary, bitwise/shift, slice-step/bound, empty-collection, `break`/`continue`, branch-simplification, and safe statement-swap mutation operators.
   - `pytest` exit code `1` could conflate import/collection errors or unhandled crashes with assertion kills.
   - No semantic `EQUIVALENT` mutant filtering (`MutantStatus.EQUIVALENT`) or class-method witness test synthesis.
3. **Proposed Changes**:
   - Expand `operators.py` with verified AST mutation operators (skipping docstrings, `__main__` guards, and imports for `stmt_swap`) and `check_mutant_equivalence()` / `filter_equivalent_mutants()`.
   - Strictly classify `KILLED` (verified assertion/`pytest.raises` failures) vs `CRASHED` (collection/`ImportError`/unhandled exceptions) vs `TIMEOUT` vs `EQUIVALENT` vs `UNCOVERED` in `runner.py`.
   - Extend `test_synth.py` for class methods (`instance`, `staticmethod`, `classmethod`), regression tests from Dept B/E verdicts, and closed-loop verification on original vs mutated code.
4. **Implemented Changes**:
   - `src/tracelens/mutation/operators.py`: Added `unary_op`, bitwise/shift `op`, `int`/`int_dec`, `str` sentinel, `slice_del_step`/`slice_lower_*`/`slice_upper_*`, `col_empty`, `branch_true`/`branch_false`, `break_continue`, `stmt_swap`, `find_site_records()`, and semantic equivalence filtering.
   - `src/tracelens/mutation/runner.py`: Implemented `_classify_failure()`, strict `compute_mutation_score()` (`assertion_killed_score`, `equivalent_excluded_score`, `non_passing_rate`), deterministic parallel `ThreadPoolExecutor` worker execution, and witness-backed `_build_survived_explanation()`.
   - `src/tracelens/synthesis/test_synth.py`: Implemented `_discover_callables()`, `synthesize_tests_from_mutations()`, and `synthesize_regression_tests_from_verdicts()` with isolated temporary-copy verification (`verified_passes_original`, `verified_kills_mutant`).
5. **Tests Performed**:
   - `tests/test_dept_d_mutation.py` (**7** tests) + **3** Hypothesis/scoring/real-`pytest` tests in `tests/test_verification_differential.py` + `OrderFlow` `e13df8d..b67987f` mutation run.
6. **Results**:
   - Hypothesis property testing (`40` examples) confirmed every `find_sites()` mutant yields valid compilable Python.
   - On `OrderFlow` `e13df8d..b67987f`: `144` mutants evaluated (`23` killed, `66` survived, `45` crashed, `10` uncovered, `0` timeout; `16.0%` strict assertion-killed score, `47.2%` non-passing rate) and **`2/2` synthesized tests** were closed-loop verified killers.
7. **Remaining Limitations**:
   - High `CRASHED` counts can occur when syntactic mutations trigger `TypeError`/`ImportError` in dynamically typed code; equivalent filtering cannot prove equivalence outside Dept B's liftable subset; synthesis skips `*args`/`**kwargs`/keyword-only/external-fixture callables.
8. **Integration Requirements**:
   - Scoped by Dept A (`changed_lines`, `ChangeImpact`); invokes Dept B (`compare_functions`) for equivalence filtering and witness generation; outputs `MutationResult` and `SynthesizedTest` to Dept F reports and `investigate.py`.

---

### Department E — Historical Intelligence (`src/tracelens/history_intel/`)

1. **Existing State (v1)**:
   - `commits.py` and `bisect.py` performed basic commit-to-commit expression/function comparison and `--first-parent` bisect, treating unparseable/missing commits leniently.
2. **Identified Limitations**:
   - No verification that a semantic divergence between revisions actually overlaps the git diff hunks (`_verify_span_in_diff`).
   - `semantic_bisect()` lacked `--topo-order` full-DAG mode, tree-snapshot witness re-verification (`witness_snapshot_verified`), and explicit `ambiguous_commits` tracking when encountering `UNKNOWN`/`UNSUPPORTED`.
   - No multi-commit symbol evolution timeline (`track_symbol_evolution`) across renames.
3. **Proposed Changes**:
   - Add diff-hunk verification (`_parse_raw_diff_hunks`, `_verify_span_in_diff`), class-method extraction, commit metadata, and explicit classification buckets (`equivalent_refactor`, `behavioural_change_verified`, `unverified_change`) in `commits.py`.
   - Harden `semantic_bisect()` with `full_dag`, `ambiguous_commits` split searching, and snapshot replay verification (`bisect.py`).
   - Implement `track_symbol_evolution()` (`evolution.py`) tracking functions and `ClassName.method` across commits including file/symbol renames.
4. **Implemented Changes**:
   - `src/tracelens/history_intel/commits.py`: `HistoricalExpressionDiff`, diff-verified `analyze_commit_diff()` using `ast_diff` + `changed_renames()` + `compare_functions()`.
   - `src/tracelens/history_intel/bisect.py`: `BisectStep`, `SemanticBisectResult`, `semantic_bisect()` with `full_dag`, `witness_inputs`, `predicate`, `ambiguous_commits`, and `witness_snapshot_verified`.
   - `src/tracelens/history_intel/evolution.py`: `SymbolEvolutionStep`, `SymbolEvolutionTimeline`, `track_symbol_evolution()`.
5. **Tests Performed**:
   - `tests/test_dept_e_history.py` (**6** tests) + `test_dept_e_git_show_cross_verification_and_bisect_ambiguous_commits` in `tests/test_verification_differential.py` + `OrderFlow` 10-commit validation + 5 external repos.
6. **Results**:
   - Cross-verification against raw `git show <rev>:<path>` + `exec()` confirmed `analyze_commit_diff()` witnesses.
   - `semantic_bisect()` isolated `OrderFlow` `cc0e8a4` in **2 steps** (`0.306s`) and accurately handled ambiguous `UNKNOWN`/`UNSUPPORTED` commits both before and after divergence.
   - Across all 5 external repos (`click`, `pluggy`, `bottle`, `markupsafe`, `itsdangerous`), `history-diff` produced **`0` false-positive regression candidates**.
7. **Remaining Limitations**:
   - `semantic_bisect()` defaults to `--first-parent` and probes a fixed `(file, func)` path (renames require `track_symbol_evolution()`).
   - Shallow clones or missing parent revisions yield `ambiguous_commits` (`UNKNOWN`).
8. **Integration Requirements**:
   - Uses Dept A (`git_scope`, `ast_diff`) and Dept B (`compare_functions`, `replay_function_in_subprocess`); feeds `HistoricalExpressionDiff`, `SymbolEvolutionTimeline`, and `SemanticBisectResult` into Dept F (`build_evidence_graph`, `build_timeline`, `detect_contradictions`) and `investigate.py`.

---

### Department F — Correlation, Reporting & Central Orchestration (`src/tracelens/correlation/`, `src/tracelens/reporting/`, `src/tracelens/investigate.py`, `src/tracelens/cli.py`)

1. **Existing State (v1)**:
   - `correlator.py`, `refactor.py`, `html_report.py`, `pdf_report.py`, and `sarif.py` generated flat `CorrelatedFinding` lists without a typed provenance graph, contradiction detection, epistemic taxonomy, or unified end-to-end orchestrator.
2. **Identified Limitations**:
   - No typed `EvidenceGraph` linking A–F nodes with explicit edge justifications (risk of bare-name cross-file false linking).
   - No cross-system contradiction detection or 7-way epistemic status / confidence / uncertainty propagation.
   - No central `run_investigation()` pipeline or strict non-conflation classifier separating `confirmed_regression`, `intentional_change`, and `unresolved_behavioural_difference`.
   - Over-redaction risk when `RedactionPolicy.redact_structure()` was applied to `source_graph` symbol maps (`click` symbols like `password_option`, `_scan_tokens`).
3. **Proposed Changes**:
   - Build `correlation/graph.py` (`EvidenceGraph`, `detect_contradictions()` across 4 categories, `build_timeline()`, `redact_preserving_schema()`).
   - Upgrade `correlator.py`, `refactor.py`, `html_report.py` (interactive filters + provenance SVG, zero CDN, XSS-safe), `pdf_report.py` (summary tables, contradictions, timeline, `_pdf_safe()`), and `sarif.py` (v2.1.0 `epistemicStatus` + `relatedLocations`).
   - Implement `investigate.py` (`run_investigation()`, `InvestigationResult`) and CLI `investigate` subcommand (`--read-only`, `--html`, `--pdf`, `--sarif`, `--out-json`, `--run-runtime`, `--run-mutation`, `--synth-tests`, `--bisect`).
4. **Implemented Changes**:
   - `src/tracelens/correlation/graph.py`: Exact `(file, symbol)`/`(file, lineno)` provenance linking, 4 contradiction categories (`semantic_vs_runtime_divergence`, `semantic_vs_mutation_mismatch`, `refactor_vs_history_mismatch`, `incomplete_trace_unchanged_claim`), `build_timeline()`, and `redact_preserving_schema()`.
   - `src/tracelens/correlation/correlator.py` & `refactor.py`: 7-way `EpistemicStatus` mapping, `uncertainty_reasons`, `related_evidence_ids`, class-method `verify_refactor()`, and `INTENTIONAL_CHANGE` corroboration.
   - `src/tracelens/reporting/`: Upgraded `html_report.py` (`_safe_json_for_script`, zero-CDN SVG graph & filters), `pdf_report.py`, and `sarif.py`.
   - `src/tracelens/investigate.py` & `cli.py`: Full A–F orchestrator with AST-only default (`run_runtime=False`, `run_mutation=False`), `--read-only` fallback, strict `_compute_classification_summary()`, and `_validate_output_path()`.
5. **Tests Performed**:
   - `tests/test_dept_f_reporting.py` (**7** tests) + `tests/test_end_to_end_v2.py` (**6** tests) + **3** adversarial XSS/PDF/SARIF/non-conflation tests in `tests/test_verification_differential.py` + `OrderFlow` & 5 external repo artifact exports.
6. **Results**:
   - Verified 7-way `EpistemicStatus` coverage, all 4 contradiction categories, zero-CDN XSS safety, extractable PDF bytes (`9,113` chars on `OrderFlow`, `267,387` chars on `click`), and SARIF v2.1.0 validity across all 6 repos.
   - Confirmed strict non-conflation (`OrderFlow` AST-only `is_free_shipping_eligible` stays `unresolved_behavioural_difference`; failing baseline suite triggers `confirmed_regression`).
7. **Remaining Limitations**:
   - Cross-department linking relies on static `(file, symbol)` / `(file, lineno)` matching; HTML SVG previews cap at `36` nodes and PDF caps at `50` timeline entries / `25` edges; AST-only default leaves uncorroborated `DIFFERENT` verdicts as `unresolved_behavioural_difference`.
8. **Integration Requirements**:
   - Acts as the final synthesis hub (`InvestigationResult`, `schema_version="2.0.0"`) consuming all outputs from Departments A–E under `ExecutionPolicy` (`isolation_only_not_security_sandbox`) and exporting JSON, HTML, PDF, and SARIF v2.1.0.

---

## 5. Live Full-Suite Verification

- **Collection**: `.venv/bin/pytest -q --collect-only` → **`162` tests collected in `0.29s`** across `15` test files.
- **Execution**: `.venv/bin/pytest -q` → **`162 passed in 305.79s (0:05:05)`** across all `15` test files on Python `3.14.4` (`Linux-7.0.0-48-generic-x86_64-with-glibc2.43`).
