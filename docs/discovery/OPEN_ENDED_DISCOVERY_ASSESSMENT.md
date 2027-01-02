# TraceLens — Open-Ended Behavioural Bug Discovery Assessment

**Repository:** `/home/parshv-chandaria/Documents/TraceLens-Platform`  
**Verified Baseline:** `5782a67ac09d74357277a7d25d7402526c39acc2` (`main`, synchronized `0/0` with `origin/main`, clean working tree)  
**Scope of Phase 1:** Read-only whole-engine assessment and architectural design. No production files (`src/`, `tests/`, `pyproject.toml`, `scripts/`, `.github/`) were modified and no commits were created.

---

## 1. Executive Assessment

TraceLens already possesses strong foundational primitives across all six departments (`A: Source`, `B: Semantic`, `C: Runtime`, `D: Mutation`, `E: History`, `F: Correlation`) plus Stage 3 causal caller propagation, Stage 4 guided exploration and verification, and Stage 5 historical validation. Its security isolation (`OsSandbox`), conservative epistemic separation (`PROVEN`, `EXPERIMENTALLY_OBSERVED`, `INFERRED`, `UNKNOWN`, `UNSUPPORTED`), and accelerated pre-forked test execution (`2.92s` smoke gate, `89.07s` full 568-test suite under `-n 8`) are genuine strengths.

However, when evaluated against the goal of **open-ended behavioural bug discovery in unfamiliar Python repositories** (especially without relying on pre-supplied test suites or curated single-file harnesses), the end-to-end orchestration stops far short of the underlying components' capabilities:

1. **Multi-file and class-method capabilities exist in lower layers but are stripped by orchestration gates.** `compare_callables_sandboxed` (`src/tracelens/semantic/diff_runner.py`) supports `package_old_dir`, `package_new_dir`, `module_name`, `@property`, `@classmethod`, `@staticmethod`, and zero-arg class methods, yet `analyze_commit_diff` (`src/tracelens/history_intel/commits.py:341-349`) and `_process_commit_diff_verdicts` (`src/tracelens/investigation/stage_runtime_semantic.py:172-205`) block `"." in symbol` edits and never pass package directories.
2. **State, in-place mutation, constructors, and non-callable changes are systematically blind spots.** Differential workers compare scalar returns, exceptions, and `stdout`/`stderr`, ignoring mutated input arguments, mutated `self.__dict__`, call-order state leakage, and classes with non-zero-arg `__init__`. Module constant/config changes do not seed Stage 3 caller propagation (`src/tracelens/impact/propagation.py`).
3. **Classification and validation lean too heavily on pre-existing tests or keyword heuristics.** Without `--run-runtime` or `--run-mutation`, `compute_classification_summary` (`src/tracelens/investigation/classification.py`) leaves valid `DIFFERENT` verdicts stuck as `unresolved_behavioural_difference`; `test_diff_validator.py:213-216` requires both `assertion_failure` and keyword-based `DOCUMENTED_INTENT`; and `stage_mutation_synth.py` aborts the mutation phase entirely when tests are absent or failing.
4. **Key Stage 4/5 capabilities are opt-in or disconnected from `investigate`.** `propose_and_verify_patch` (`src/tracelens/investigation/patch_proposer.py:240`) has zero callers in `src/tracelens/`; Stage 3 caller execution requires `--sandboxed-propagation`; Stage 5 historical validation requires `--validate-history`; and `verify_reproducer` (`src/tracelens/synthesis/repro_verifier.py`) stages only single-file `mod_old.py`/`mod_new.py`.

---

## 2. Complete Pipeline Trace & Component Status

Observed execution order in `src/tracelens/investigate.py` (`run_investigation`, `STAGE_REGISTRY`) and `src/tracelens/investigation/pipeline.py`:

```text
investigate(repo, base, head, ...)
  ├─ [order 10] stage_source.py :: run_source_stage
  │     _scope_git_changes -> _discover_project_state -> _build_tree_diff (only changed_map files!)
  │     -> build_project_graph -> compute_change_impact
  ├─ [order 20] stage_runtime_semantic.py :: run_runtime_stage
  │     load_runs -> (if run_runtime & entry: run_traced) -> compare_runs
  │     -> mine_domain_assumptions -> _process_commit_diff_verdicts / _process_working_tree_verdicts
  ├─ [order 30] stage_runtime_semantic.py :: run_semantic_history_stage
  │     track_symbol_evolution -> semantic_bisect (if --bisect)
  ├─ [order 40] stage_mutation_synth.py :: run_mutation_synth_stage
  │     (if --run-mutation & tests_exist: build_coverage_details -> run_mutants)
  │     -> (if --synth-tests: synthesize_tests_from_mutations / verdicts)
  ├─ [order 45] stage_history_validation.py :: run_history_validation_stage
  │     STRICTLY GATED: only if ctx.validate_history and ctx.is_git (max 5 candidates, 3 targets/candidate)
  ├─ [order 46] stage_propagation.py :: run_propagation_stage
  │     propagate_behavioural_impact (sandboxed replay GATED on allow_sandboxed_propagation=False by default)
  └─ [order 50] stage_correlation.py :: run_correlation_stage
        verify_refactor -> compute_predictive_impact -> C2/C3/C4 -> build_root_cause_groups
        -> build_correlated_report -> build_cross_boundary_reproducers -> export_capsule
        (propose_and_verify_patch is NOT wired anywhere in this stage)
```

---

## 3. Six-Department Integration Audit

| Department / Layer | What Works Well Today | Incomplete / Narrow Patterns | Disconnected / Gated Capabilities |
|---|---|---|---|
| **A — Source & Graph** (`source/graph.py`, `ast_diff.py`, `graph_extensions.py`) | Module/class/MRO method resolution, decorator/callback edges, Tarjan SCC cycle detection, structural AST diff with alpha-normalization. | `stage_source.py` `_build_tree_diff` populates `old_tree_files`/`new_tree_files` only for `ctx.changed_map`, omitting unchanged callers/constants for full-repo tree diffs. | Unresolved dynamic attribute calls collapse to `"unresolved"` without typed property/protocol fallback. |
| **B — Semantic & Input Exploration** (`semantic/function_lift.py`, `cfg_extract.py`, `grammar.py`, `diff_runner.py`, `input_explorer.py`, `nondeterminism.py`) | Sound Z3 proofs for pure arithmetic/bool/limited-str-container functions with independent subprocess replay; guided boundary/delimiter/proxy/overflow probes; repeated-run nondeterminism classifier. | `grammar.py` & `cfg_extract.py` reject `yield`/`await`, `*args`/`**kwargs`, `self.attr` mutation, arbitrary decorators, `/`, `**`, bitops; `input_explorer.py` generates only scalar/shallow containers. | `compare_callables_sandboxed` multi-file `package_old_dir`/`package_new_dir` & `Class.method` hooks are bypassed by `commits.py:348` and `stage_runtime_semantic.py:175`. `effect_rules.py` blocks import-time `importlib`/`getattr` inside `OsSandbox`. |
| **C — Runtime, Drift & Flakiness** (`runtime/tracer.py`, `compare.py`, `domain_miner.py`, `drift/monitor.py`, `flakiness/analyzer.py`) | Safe process-isolated `sys.settrace` capture, secret redaction, completeness caveats, runtime domain mining, drift/flakiness scanning. | `run_runtime=False` by default and requires `--entry`; when no prior runs exist, `mined_dom` is `None`, disabling Tier 2 refinement in `_process_commit_diff_verdicts`. | `compare.py` captures variable snapshots only when line tracing ran on identical entry invocations; no call-order sensitivity probing. |
| **D — Mutation, Reproducers & Synthesis** (`mutation/runner.py`, `mutation/_fast_exec.py`, `synthesis/repro_verifier.py`, `investigation/reproducer.py`, `patch_proposer.py`) | Pre-forked sterile test supervisor (`_fast_exec.py`), strict crash-vs-kill separation, independent `OsSandbox` reproducer execution separating execution/difference/contract/regression. | `stage_mutation_synth.py` aborts completely if `tests/` missing or baseline fails; `repro_verifier.py` writes only single-file `mod_old.py`/`mod_new.py`; `_build_patch_suggestion` handles only single `return` expression swaps. | `patch_proposer.py:240` (`propose_and_verify_patch`) is completely disconnected from `src/tracelens/`. |
| **E — History & Fix Validation** (`history_intel/commits.py`, `bug_discovery.py`, `intent_analyzer.py`, `fix_validator.py`, `test_diff_validator.py`) | Clean non-shallow/root/merge/rename handling, incomplete-history preservation, strict `HistoricalFixVerdict` gates, secret redaction across outputs. | `commits.py:345` blocks Tier 2 on `"." in edit.symbol_new` and `diff_source_trees` only runs on removed-to-added files; `test_diff_validator.py:213-216` requires `assertion_failure` + `DOCUMENTED_INTENT`; `_HIST_TEST_WORKER` uses `pytest.main`. | Entire Stage 5 validation (`stage_history_validation.py`) is dormant unless `--validate-history` is passed. |
| **F — Correlation, Classification & Reporting** (`investigation/classification.py`, `correlation/root_cause.py`, `correlator.py`, `reporting/evidence_contract.py`) | Explicit 6-bucket non-conflating classifier, root-cause grouping separating independent root edits, integrity-hashed `CorrelatedReport` & shared `evidence_contract`. | Without runtime or test failure signals, `DIFFERENT` verdicts stay in `unresolved_behavioural_difference`; only explicit semantic verdicts seed Stage 3 propagation. | Zero-test expectation signals (unhandled crash on valid annotated/caller-used domain, state invariant break) are not synthesized into verifiable expectation records. |

---

## 4. Key Reasons Real Bugs Are Missed or Misclassified

1. **Structural Gate Drops Real Targets Before Analysis Even Starts:** Methods on classes (`"." in symbol`), non-zero-arg constructors, async/generator coroutines, and decorated functions are skipped or left `UNSUPPORTED` before Tier 2 exploration runs.
2. **Single-File Isolation Fails on Normal Packages:** Because `commits.py`, `stage_runtime_semantic.py`, and `repro_verifier.py` copy single source files instead of staging full package snapshots, relative imports (`from .foo import bar`) fail inside the sandbox with `ImportError`.
3. **Output-Only Differential Oracles Miss Stateful Bugs:** Comparing return values alone misses mutated lists/dicts/objects passed by reference, altered `self` attributes, cache/global state corruption, and method call-order regressions.
4. **Over-Aggressive Static Effect Blocking Inside Already-Isolated Sandboxes:** Labeling `importlib` (e.g., `importlib.metadata.version`) or `getattr` as `BLOCKING_EFFECT_KINDS` aborts dynamic verification even when executing read-only inside network-disabled Bubblewrap (`OsSandbox`).
5. **Over-Reliance on Supplied Tests for Regression Confirmation:** When a repository lacks regression tests covering a new commit (precisely where open-ended discovery matters most), `classification.py` cannot distinguish a genuine crash/bug from an unverified diff, and `test_diff_validator.py` rejects fixes whose failure mode was a runtime crash (`TypeError`/`KeyError`) rather than an `AssertionError`.

---

## 5. Performance & Repeated-Analysis Observations

Profiling results established in [TEST_EXECUTION_PERFORMANCE_REPORT.md](file:///home/parshv-chandaria/Documents/TraceLens-Platform/docs/validation/TEST_EXECUTION_PERFORMANCE_REPORT.md) (`568` tests in `89.07s` under `-n 8`, `2.92s` smoke tier) must be preserved. Beyond subprocess test speed, static and dynamic open-ended discovery currently incurs avoidable repeated work:
- **Repeated graph construction:** `analyze_caller_effects_pair` (`src/tracelens/semantic/effect_scope.py:249-256`) calls `build_project_graph(".", files=old_tree)` and `build_extended_graph_intel(".", ...)` independently when `old_graph` is not pre-shared.
- **Repeated AST parsing across stages:** `_extract_callables` (`commits.py`, `stage_runtime_semantic.py`), `diff_ast_sources`, `analyze_repo_symbol_effects`, `extract_callee_signature`, and `extract_caller_call_paths` independently re-parse identical file sources.
- **Per-target cold sandbox startups in direct verification:** While Stage 3 uses batched worker waves (`propagation_worker.py`), Tier 2 commit evaluation (`diff_runner.py`), reproducer checking (`repro_verifier.py`), and patch verification (`patch_proposer.py`) still spawn single-target Bubblewrap subprocesses.

---

## 6. Cross-Cutting Conclusion

TraceLens does not need a rewrite; its symbolic core, `OsSandbox` boundary, Stage 3 propagation prover, and Stage 4/5 evidence contracts are sound foundations. Unlocking genuine open-ended bug discovery across unfamiliar Python repositories requires **connecting and generalizing those layers**: full-package snapshot staging, state/argument/sequence observability, constructor-aware input synthesis, constant/class/decorator propagation triggers, policy-safe sandbox execution of benign dynamic reflection, and explicit non-test expectation checking without weakening epistemic rigor.
