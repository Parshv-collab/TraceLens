# TraceLens-Platform v2: Supported Capabilities Specification

This specification documents the exact implemented capabilities, assumptions, classifications, CLI commands, and report formats of TraceLens-Platform v2 (`PLATFORM_VERSION = "0.1.0"`, `SCHEMA_VERSION = "1.0.0"`, `INVESTIGATION_SCHEMA_VERSION = "2.0.0"`).

---

## 1. Department Capabilities (A–F)

### Department A — Source & Change Intelligence (`tracelens.source`)
- **Project Discovery & Incremental Cache**: `discover_project()` and `discover_project_incremental()` hash `.py` files with SHA-256, extract AST spans (`AstSpan`), capture per-file `syntax_error`, and persist `.tracelens/cache/source_index.json` keyed by `(rel_path, sha256, SCHEMA_VERSION)`.
- **Git Diff & Rename Scoping**: `changed_lines()` (`include_deletions=True`, `detect_renames=True`), `changed_renames()` (`git diff -M`), `get_raw_diff()`, `get_file_at_revision()`, and `get_commit_metadata()`.
- **Structural AST Diffing**: `diff_ast_sources()` and `diff_source_trees()` classify symbol changes (`added`, `removed`, `renamed`, `moved`, `signature_changed`, `body_modified`) using alpha-normalized body hashes and multiset token Jaccard similarity.
- **Project & Impact Graph**: `build_project_graph()` resolves modules, imports, inheritance (`class_bases`), definitions, references, and conservative call edges; `compute_change_impact()` computes transitive reverse-dependency `affected_symbols`, `affected_files`, `affected_tests`, and `impact_paths`.

### Department B — Precision Semantic Engine (`tracelens.semantic`)
- **Default Pure Domain (`int_bool_none`)**:
  - Binary ops: `+`, `-`, `*`, `//`, `%`
  - Unary ops: `+`, `-`, `not`
  - Bool ops: `and`, `or` (with Python short-circuit and truthiness semantics)
  - Comparisons: `<`, `<=`, `>`, `>=`, `==`, `!=`, `is`, `is not` (including chained comparisons)
  - Conditionals: ternary `IfExp`, `if/elif/else`
- **Extended `str` / Container Domain (`allow_str_container=True` or `modelled_domain` / `var_types` opt-in)**:
  - Constants & literals: `str`, `list`, `tuple`, `set`, `dict` (without `**` unpacking)
  - Membership & indexing: `in`, `not in`, `Subscript` reads, `Slice`
  - Pure calls: `len(x)`, `s.startswith(...)`, `s.endswith(...)`, `s.strip(...)`, `s.lower()`, `s.upper()`, `d.get(...)`
  - Bounds: `str_max_len` (default `32`), `container_max_len` (default `16`)
- **Function & CFG Lifting (`function_lift.py`, `cfg.py`)**:
  - Sequential statements, `Assign`, `AnnAssign`, `AugAssign`, `If`, `Return`, `Pass`
  - Class methods (`self`/`cls` attribute reads via `self.attr` synthesis, `@staticmethod`, `@classmethod`, `@property`; `self` mutation and `self.method()` calls remain `UNSUPPORTED`)
  - Bounded `for ... in range(...)` and `while` loops (`max_loop_iterations`, default `8`) with `break` and `continue`
  - Explicit `raise` and `try/except` handling over `SUPPORTED_EXCEPTION_TYPES` (`Exception`, `ValueError`, `TypeError`, `ZeroDivisionError`, `KeyError`, `IndexError`, `RuntimeError`, `AssertionError`, `LookupError`, `ArithmeticError`) when `allow_exceptions=True`
- **DomainAssumptions & Soundness Rules**:
  - `DomainAssumption(var_types, int_bounds, modelled_domain, allow_str_container, max_loop_iterations, allow_exceptions, str_max_len, container_max_len, bounded_exhaustive)`
  - `VerdictStatus.DIFFERENT` requires confirmation by isolated Python subprocess replay (`replay_in_subprocess` or `replay_function_in_subprocess`, with opt-in `SAFE_REPLAY_BUILTINS` when needed).
  - `VerdictStatus.EQUIVALENT` is never claimed when domains are truncated without a Z3 proof or `bounded_exhaustive=True`, or when loops hit `max_loop_iterations` without proven bounds.
  - `Z3Backend` defers `//` (`FloorDiv`) and `%` (`Mod`) to Python-semantics boundary evaluation (`builtin-boundary` / `cfg-boundary`).

### Department C — Runtime Intelligence (`tracelens.runtime`)
- **Isolated Subprocess Tracing (`run_traced`)**: `sys.settrace` + `threading.settrace` capturing `functions_executed`, `call_edges`, `var_snapshots`, `exceptions`, plus v2 telemetry: `duration_ms`, `peak_memory_kb` (`tracemalloc`), `threads_observed`, `missing_event_reasons`, `state_transitions` (optional `trace_lines=True`), and `type_observations`.
- **Append-Only History (`save_run`, `load_runs`)**: Stores `.tracelens/runs/run-NNNN.json` in exclusive `"x"` mode; `execution_record_from_dict()` reads both v1 and v2 records cleanly; corrupt files degrade to `corrupt=True`.
- **Run Comparison (`compare_runs`)**: Produces `labels`, `sections` (`change`, `evidence`, `consequence`), `performance_delta`, `state_transition_diffs`, and explicit `completeness_caveats`.
- **Domain Mining (`mine_domain_assumptions`, `mine_project_domains`)**: Infers `var_types` (`int`, `bool`, `none`, `int_or_none`, `str`, `list_int`, `tuple_int`, `dict_str_int`, `set_int`, `float`, etc.), `int_bounds` (with configurable `margin`), `str_max_len`, `container_max_len`, and `allow_str_container` from complete non-corrupt runs.

### Department D — Mutation Intelligence & Synthesis (`tracelens.mutation`, `tracelens.synthesis`)
- **Mutation Operators (`operators.py`)**:
  - Comparison swaps (`cmp`: `<`/`<=`, `>`/`>=`, `==`/`!=`, `in`/`not in`, `is`/`is not`)
  - Binary/boolean/augmented ops (`op`: `+`/`-`, `*`/`/`, `//`/`/`, `%`/`*`, `**`/`*`, `and`/`or`, bitwise `&`/`|`/`^`, shifts `<<`/`>>`)
  - Unary & boolean tests (`del_not`, `unary_op`, `neg_test`, `branch_true`, `branch_false`)
  - Control flow (`break_continue`, `ret_none`, `del_stmt`, `stmt_swap`)
  - Slicing & literals (`slice_del_step`, `slice_lower_inc`, `slice_lower_dec`, `slice_upper_inc`, `slice_upper_dec`, `bool`, `int`, `int_dec`, `str`, `col_empty`)
  - Multiline `# pragma: no mutate` span suppression
- **Coverage & Scoring (`coverage.py`, `runner.py`)**:
  - Subprocess per-test line coverage for both `unittest` and `pytest` (`--runner auto|unittest|pytest`)
  - Mutant statuses: `killed` (verified test assertion failure), `survived`, `crashed` (collection/unhandled runtime error), `timeout`, `uncovered`, `unsupported`, `equivalent` (proven by Dept B)
  - Score metrics: `assertion_killed_score`, `equivalent_excluded_score`, `non_passing_rate`
- **Closed-Loop Test Synthesis (`synthesis/test_synth.py`)**:
  - Generates `pytest` or `unittest` tests for top-level functions and classes (instance, `@staticmethod`, `@classmethod` methods) from verified witnesses, verifying `verified_passes_original` and `verified_kills_mutant` in isolated temporary copies.

### Department E — Historical Intelligence (`tracelens.history_intel`)
- `analyze_commit_diff`: Commit-pair AST/expression/callable diffing with hunk verification (`diff_verified`) and replay-confirmed `regression_candidates`.
- `track_symbol_evolution`: Multi-commit `SymbolEvolutionTimeline` following file/symbol renames and intermediate fix churn.
- `semantic_bisect`: Binary search over `--first-parent` or full DAG (`full_dag=True`, `--topo-order`), tracking `ambiguous_commits` and `witness_snapshot_verified`.

### Department F — Correlation, Non-Conflation & Reporting (`tracelens.correlation`, `tracelens.reporting`)
- **7-Way `EpistemicStatus` Tags**:
  1. `directly_observed` — direct source discovery, runtime execution records, or raw mutation execution facts
  2. `solver_derived` — algebraic/Z3/CFG equivalence proofs or solver-only outcomes
  3. `independently_verified` — replay-verified witnesses, verified bisect snapshots, or verified refactor diffs
  4. `correlated` — cross-subsystem joins (e.g., runtime comparison, impact analysis, test-gap survivor recommendations)
  5. `hypothesis` — unconfirmed mutation survivors or uncorroborated signals
  6. `recommendation` — actionable test-gap or verification suggestions
  7. `unknown_unsupported` — undecided, truncated, corrupt, or unsupported items
- **4-Way `EvidenceKind` Summary Tags**: `VERIFIED_OBSERVATION`, `SOLVER_RESULT`, `HYPOTHESIS`, `RECOMMENDATION`.
- **Non-Conflation Classification Rules (`investigate._compute_classification_summary`)**:
  - `equivalent_refactor`: `EQUIVALENT` verdict not contradicted by runtime regression.
  - `confirmed_regression`: `DIFFERENT` + verified witness corroborated by direct runtime failure/exception on the altered symbol, surviving semantic-diverging mutant on the altered span, or failing baseline tests.
  - `intentional_change`: `DIFFERENT` + verified witness covered by passing tests without runtime regression or surviving diverging mutants (never asserted in AST-only mode without test execution).
  - `unresolved_behavioural_difference`: `DIFFERENT` + verified witness lacking independent corroboration (explicitly prevents conflating behavioural difference with bug).
  - `test_gap`: `MutantStatus.SURVIVED` items with optional verified witnesses.
  - `unknown_unsupported`: `UNKNOWN`/`UNSUPPORTED`/`ERROR` verdicts, `CRASHED`/`TIMEOUT`/`UNCOVERED`/`UNSUPPORTED` mutants, contradicted `EQUIVALENT` verdicts, or incomplete runtime traces.
  - (`verify_refactor()` uses `RefactorVerificationItem.classification`: `EQUIVALENT_REFACTOR`, `SILENT_BUG_DETECTED`, `INTENTIONAL_CHANGE`, `UNKNOWN`, `UNSUPPORTED`.)

---

## 2. CLI Subcommands (11 Total)

1. `tracelens check-expr OLD NEW [--type VAR=TYPE ...] [--bounds LO HI] [--json]`
2. `tracelens record PROJECT [--entry ENTRY] [--env KEY=VALUE ...] [--timeout S] [--interactive] [-- ...]`
3. `tracelens compare PROJECT [--prev ID] [--curr ID] [--json]`
4. `tracelens history PROJECT`
5. `tracelens mutate [--src DIR] [--tests DIR] [--base REV] [--all] [--jobs N] [--min-score PCT] [--semantic] [--runner auto|unittest|pytest] [--json]`
6. `tracelens synth-tests [--src DIR] [--tests DIR] [--base REV] [--all] [--framework pytest|unittest] [--out PATH]`
7. `tracelens mine-domains PROJECT [--margin N] [--json]`
8. `tracelens verify-refactor REPO [BASE] [HEAD] [--src DIR] [--json]`
9. `tracelens bisect REPO GOOD_REV BAD_REV FILE FUNC [--json]`
10. `tracelens history-diff REPO BASE [HEAD] [--src DIR] [--json]`
11. `tracelens investigate REPO [--base REV] [--head REV] [--src DIR] [--tests DIR] [--entry SCRIPT] [--run-runtime] [--run-mutation] [--synth-tests] [--max-commits N] [--bisect] [--read-only] [--html PATH] [--pdf PATH] [--sarif PATH] [--out-json PATH] [--json]`

---

## 3. Report Formats

- **JSON (`--out-json` / `--json`)**: Full serialized `InvestigationResult` (`schema_version = "2.0.0"`) including `correlated_report` (`1.0.0`), `nodes`, `edges`, `contradictions`, `timeline`, `classification_summary`, `synthesized_tests`, and `limitations`.
- **HTML Behavioural Time-Machine (`--html`)**: Self-contained interactive HTML with summary cards, SVG call graph, contradiction cards, layered Department A–F provenance graph SVG, investigation timeline table, multi-axis filters (Kind, Epistemic, Department, text search), synthesized tests, and embedded JSON summary.
- **Extractable PDF (`--pdf`)**: `fpdf2` multi-section document containing Provenance Manifest, Executive Summary, Contradictions, Timeline, Evidence Provenance Graph Summary, Correlated Findings, Auto-Synthesized Tests, and Explicit Limitations.
- **SARIF v2.1.0 (`--sarif`)**: Rules `SEM`, `RUN`, `MUT`, `REC`, `HIST`, `CONTRA` with `physicalLocation`, `relatedLocations` mapped from `related_evidence_ids`, and `epistemicStatus`/`confidence`/`uncertaintyReasons` properties.
