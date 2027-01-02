# TraceLens — Open-Ended Discovery Implementation Roadmap

**Baseline:** `5782a67ac09d74357277a7d25d7402526c39acc2`  
**Execution Constraints Preserved:** Maintain `_fast_exec.py` test acceleration (`2.92s` smoke, `89.07s` full `-n 8`), never weaken `OsSandbox` isolation, never modify target repositories, and keep strict epistemic separation.

---

## 1. Prioritisation Matrix

| ID | Improvement Area | Real-World Detection Value | Correctness Risk | Complexity | Target Milestone |
|---|---|---|---|---|---|
| **IMP-1** | Remove `"." in sym` & `mined_dom` blockers; unify package staging across commits/runtime/repro | **CRITICAL** | Low-Medium (must preserve relative import safety) | Medium | **Phase D1** |
| **IMP-2** | Relax over-blocking static import/getattr gates inside verified `OsSandbox` (with uncertainty tracking) | **HIGH** | Medium (must block `EQUIVALENT` & host fallback) | Low-Medium | **Phase D1** |
| **IMP-3** | Observable state-delta comparison (mutated args, `self.__dict__`, warnings, sequence order) | **HIGH** | Medium (must prevent arbitrary `repr()` equivalence) | Medium | **Phase D2** |
| **IMP-4** | Constructor / dataclass / factory hydration (`ObjectBlueprint`) lifting `method_kind=='instance'` blocks | **HIGH** | Medium (must avoid invalid constructor attribution) | Medium-High | **Phase D2** |
| **IMP-5** | Propagate module constants, config defaults, class attrs & decorators to unchanged callers | **HIGH** | Low-Medium | Medium | **Phase D3** |
| **IMP-6** | Differential Z3 guard solver (`old_guard XOR new_guard`), async/generator parity & env-var probing | **MEDIUM-HIGH** | Medium | Medium | **Phase D3** |
| **IMP-7** | Expectation & Crash-Asymmetry Evidence Layer (`classification.py`, `test_diff_validator.py`) | **HIGH** | **HIGH** (prevent false `confirmed_regression`) | Medium-High | **Phase D4** |
| **IMP-8** | Wire multi-check `patch_proposer` & strengthen forward caller probing + root-cause clustering | **MEDIUM-HIGH** | Medium | Medium | **Phase D4** |
| **IMP-9** | Shared snapshot AST/Graph/Effect cache & bounded `DiscoveryBudget` controls | **MEDIUM** | Low | Low-Medium | **Phase D5** |

---

## 2. Detailed Improvement Specifications

### IMP-1: Unblock Class Methods & Unify Multi-File Package Staging
- **Existing Behaviour:** `compare_callables_sandboxed` (`src/tracelens/semantic/diff_runner.py:420-425`) supports `package_old_dir`, `package_new_dir`, `module_name`, and zero-arg class methods (`"." in name`). However, `analyze_commit_diff` (`src/tracelens/history_intel/commits.py:345`) and `_process_commit_diff_verdicts` (`src/tracelens/investigation/stage_runtime_semantic.py:175-205, 226-267`) guard Tier 2 with `"." not in sym` and omit package dirs; `_process_commit_diff_verdicts:172` also gates on `mined_dom is not None`; and `verify_reproducer` (`src/tracelens/synthesis/repro_verifier.py:203-206`) stages only `mod_old.py`/`mod_new.py`.
- **Current Limitation:** Every method edit (`Class.method`), every commit involving relative imports (`from .foo import bar`), and every zero-run investigation drops into `UNSUPPORTED` or `ImportError`.
- **Proposed Behavioural Change:**
  1. Construct lazy `base_rev`/`head_rev` source tree maps in `stage_source.py` / `commits.py` (`RevisionSnapshotIndex`) using batched Git access.
  2. Remove the `"." not in sym` gate in `commits.py` and `stage_runtime_semantic.py`, decouple Tier 2 execution from `mined_dom is not None` when `allow_execution=True`, and pass `package_old_dir`/`package_new_dir`/`module_name`.
  3. Upgrade `verify_reproducer` (`repro_verifier.py`) to stage full package snapshots into read-only `/sandbox/old_pkg` and `/sandbox/new_pkg` when `repo_root` and revisions (or snapshot maps) are supplied.
- **Expected Benefit:** Immediately enables behavioural discovery across normal multi-file Python packages and OOP codebases without requiring runtime test execution first.
- **Verification Evidence Needed:** Reproducible `DIFFERENT` witnesses on multi-file relative-import packages and class methods where pre-fix and post-fix outputs diverge inside `OsSandbox`, plus clean `verify_reproducer` confirmation.
- **Relevant Modules & Functions:**
  - `src/tracelens/investigation/stage_source.py` (`_build_tree_diff`, `run_source_stage`)
  - `src/tracelens/history_intel/commits.py` (`analyze_commit_diff`)
  - `src/tracelens/investigation/stage_runtime_semantic.py` (`_process_commit_diff_verdicts`, `_process_working_tree_verdicts`)
  - `src/tracelens/semantic/diff_runner.py` (`compare_callables_sandboxed`)
  - `src/tracelens/synthesis/repro_verifier.py` (`_resolve_snapshot_sources`, `verify_reproducer`)
- **Risks & Performance:** Staging whole repo trees per callable would be slow -> mitigate by caching one materialized temp snapshot dir per `(base_rev, head_rev)` per investigation / commit analysis rather than copying per symbol. Enforce `allow_execution` and path-traversal validation.
- **Tests Required:** Unit + integration tests with multi-file relative imports, renamed modules, `Class.method` edits without prior runs (`mined_dom is None`), and adversarial symlink/traversal checks in staged package dirs.

---

### IMP-2: Sandbox-Safe Dynamic Introspection Policy (`effect_rules.py`, `diff_runner.py`, `fix_validator.py`)
- **Existing Behaviour:** `effect_rules.py:21, 139-160` treats `importlib`, `getattr`, and `setattr` as `BLOCKING_EFFECT_KINDS` (`IMPORT_EFFECT` / `DYNAMIC_CODE`). Both `diff_runner.py` and `fix_validator.py:390-416` skip execution completely whenever `eff_prof.has_blocking_sinks` is true.
- **Current Limitation:** Benign Python patterns (`importlib.metadata.version()`, `getattr(obj, name, default)`, dynamic plugin maps) abort dynamic analysis completely even inside network-disabled, read-only Bubblewrap (`OsSandbox`).
- **Proposed Behavioural Change:**
  1. Partition `EffectKind` severity cleanly between **Host/Sandboxed-Destructive or Uncontainable Effects** and **Sandbox-Contained Dynamic/Introspection Effects** (e.g., `importlib.metadata`, `getattr`, dynamic callable lookup).
  2. When running inside verified `OsSandbox` (`sb.is_available() == True`), allow sandboxed differential execution for read-only/introspection dynamic code, tagging results with explicit uncertainty flags (`dynamic_boundary_executed`) and strictly **prohibiting `EQUIVALENT` / `PROVEN`** verdicts when matching outputs depend on unresolved dynamic paths.
  3. Keep `allow_execution=False` and `OsSandbox` unavailability strictly fail-closed (`UNSUPPORTED`).
- **Expected Benefit:** Stops discarding real Python libraries that use dynamic attribute access or package version metadata, without weakening OS isolation.
- **Verification Evidence Needed:** Deterministic divergence discovered in functions containing `getattr` / `importlib.metadata` inside `OsSandbox`, while identical outputs with `DYNAMIC_CODE` remain `UNKNOWN` (not `EQUIVALENT`).
- **Relevant Modules & Functions:**
  - `src/tracelens/semantic/effect_rules.py` (`BLOCKING_EFFECT_KINDS`, `classify_target_call`)
  - `src/tracelens/semantic/effect_ast.py`, `src/tracelens/semantic/effect_scope.py`
  - `src/tracelens/semantic/diff_runner.py` (`compare_callables_sandboxed`)
  - `src/tracelens/history_intel/fix_validator.py` (`validate_historical_fix`)
- **Risks & Performance:** Risk of accidentally relaxing security checks -> mitigate by keeping `OsSandbox` (`--unshare-net`, read-only source, `RLIMIT_*`, no host fallback) mandatory and keeping audit-hook blocks (`os.fork`, `subprocess.Popen`) unchanged in workers.
- **Tests Required:** Security tests verifying network/filesystem writes remain blocked inside `OsSandbox` even when `getattr`/`importlib.metadata` is permitted; verdict tests ensuring matching outputs under dynamic code never return `EQUIVALENT`.

---

### IMP-3: State-Delta & Call-Order Observability in Differential Execution
- **Existing Behaviour:** `_TIER2_WORKER_SCRIPT` (`diff_runner.py`), `_REPRO_WORKER_SCRIPT` (`repro_verifier.py`), and `_COORDINATOR_BODY_SRC` (`propagation_worker.py`) compare return tokens, exceptions, `stdout`, and `stderr`.
- **Current Limitation:** Functions/methods modifying mutable input arguments, mutating `self.__dict__`, mutating module globals, emitting warnings, or leaking state across repeated calls appear identical whenever return values match (often `None`).
- **Proposed Behavioural Change:**
  1. Snapshot safe typed tokens (`_encode_typed`) of mutable positional/keyword arguments and `self.__dict__` **before and after** execution in `diff_runner.py`, `propagation_compare.py`, `propagation_worker.py`, and `repro_verifier.py`.
  2. Treat reproducible pre/post arg-mutation or `self`-state deltas (under the strict non-`repr()` typed encoder) as observable behavioural divergences (`arg_mutation_diff`, `self_state_diff`), plus capture Python `warnings.catch_warnings`.
  3. Add a bounded 2-step **call-order probe** (`call(A); call(B)` vs `call(B); call(A)` in fresh sub-processes) when AST detects mutable default parameters or module/class attribute assignments (`Store` context).
- **Expected Benefit:** Catches entire families of in-place mutation, cache-corruption, and shared-state bugs invisible to output-only comparators.
- **Verification Evidence Needed:** Reproducers showing exact pre/post arg state or `self.field` mismatch (`[0, 1]` vs `[1, 0]`, `self.total: 10 -> 0`) verified across `old_root` and `new_root` inside `OsSandbox`.
- **Relevant Modules & Functions:**
  - `src/tracelens/semantic/diff_runner.py` (`_TIER2_WORKER_SCRIPT`, `_summarize_outcome`)
  - `src/tracelens/impact/propagation_compare.py`, `src/tracelens/impact/propagation_worker.py`
  - `src/tracelens/synthesis/repro_verifier.py`
- **Risks & Performance:** Deep snapshotting large objects or circular graphs adds overhead -> bound collection depth (`max_depth=4`, `max_items=32`), retain cycle guards from `runtime/tracer.py`, and run 2-step order probes only when stateful AST markers exist.
- **Tests Required:** Unit/security tests for in-place list/dict mutations returning `None`, `self.attr` mutations, custom uncomparable objects (`UNKNOWN`), mutable default arg order bugs, and cyclic containers.

---

### IMP-4: Constructor, Dataclass & Factory Hydration (`ObjectBlueprint`)
- **Existing Behaviour:** `_supports_zero_arg_instance` (`diff_runner.py:165-182`) skips classes with required `__init__` args, custom `__new__`, or external bases; `propagation_worker.py:89-91` rejects `method_kind == 'instance'`.
- **Current Limitation:** Instance methods on real data-model and service classes cannot be instantiated or tested.
- **Proposed Behavioural Change:**
  1. Add `synthesize_object_blueprints` to `src/tracelens/semantic/input_explorer.py`: statically inspect `__init__` / `@dataclass` / `NamedTuple` parameters and in-repo helper factory functions returning the class (`raw_symbols` in `ProjectGraph`), recursively up to depth 2 using guided inputs.
  2. Tag each `ObjectBlueprint` with strict provenance (`InputOrigin.STATISTICALLY_INFERRED` or `TYPE_ANNOTATION`, plus `selection_reason` naming the constructor/factory).
  3. Extend `_TIER2_WORKER_SCRIPT` and `_COORDINATOR_BODY_SRC` (`propagation_worker.py`) to construct fresh target instances from validated JSON blueprints on both `old` and `new` snapshots independently (if construction raises in only one version's `__init__`, surface constructor divergence; if both fail with missing external dependencies, record `UNEXECUTABLE`).
- **Expected Benefit:** Unlocks both Tier 2 verification and Stage 3 caller propagation for methods on non-trivial stateful classes.
- **Verification Evidence Needed:** Valid end-to-end witness & caller impact on a class requiring constructor arguments (`def __init__(self, rate: float, items: list[int])`), with instance creation failing safely inside sandbox when dependencies are external.
- **Relevant Modules & Functions:**
  - `src/tracelens/semantic/input_explorer.py`, `src/tracelens/semantic/diff_runner.py`
  - `src/tracelens/impact/propagation.py`, `src/tracelens/impact/propagation_worker.py`
  - `src/tracelens/investigation/reproducer.py` (`_build_repro_script`)
- **Risks & Performance:** Risk of constructing invalid object states that violate class invariants -> mitigate by prioritizing in-repo factory helpers when present, never claiming `confirmed_regression` on inferred/unvalidated blueprints without valid invariant evidence, and bounding blueprint count (`<= 6` per class).
- **Tests Required:** Dataclass method regression, required-arg `__init__` class + unchanged caller test, broken-`__init__` detection, and unresolvable external base class falling back cleanly to `UNSUPPORTED`/`UNEXECUTABLE`.

---

### IMP-5: Propagate Constants, Config Defaults, Class Attributes & Decorators
- **Existing Behaviour:** `propagation.py:255` (`_collect_root_plans`) starts propagation only from keys matching `semantic_verdicts`.
- **Current Limitation:** Edits to module constants (`MAX_RETRIES = 3 -> 0`), module-level dict tables, class-level attributes, and decorator bodies never trigger differential execution of unchanged callers.
- **Proposed Behavioural Change:**
  1. Extend `ast_diff.py` & `commits.py` to emit typed structural records for modified module constants/tables/class attributes and modified decorators.
  2. In `stage_propagation.py` / `propagation.py`, synthesize **Constant/Config Root Plans** querying `ProjectGraph.refs` & `ExtendedGraphIntel.decorator_edges` to find directly referencing callables.
  3. Generate guided inputs for those downstream callables using `input_explorer` and execute them differentially (`old_root` vs `new_root`) in batched `OsSandbox` waves.
- **Expected Benefit:** Enables Stage 3 to discover bugs where changing one shared constant or decorator silently breaks multiple unchanged functions across modules.
- **Verification Evidence Needed:** Unchanged caller in `api.py` reading `config.TIMEOUT` or decorated with `@validate` produces `DEMONSTRATED_DIVERGENCE` with root-cause group anchored on the constant/decorator edit.
- **Relevant Modules & Functions:**
  - `src/tracelens/source/ast_diff.py`, `src/tracelens/history_intel/commits.py`
  - `src/tracelens/impact/propagation.py`, `src/tracelens/investigation/stage_propagation.py`
  - `src/tracelens/correlation/root_cause.py`
- **Risks & Performance:** Large shared constants could fan out to dozens of callers -> bound via `bfs_depth` and priority ranking (functions referencing constant inside control/arithmetic paths first).
- **Tests Required:** Changed module constant breaking caller, changed class attribute default, changed custom decorator wrapping unchanged function, with zero regression on unmodified siblings.

---

### IMP-6: Differential Z3 Guard Exploration, Async/Generator Parity & Env-Var Probing
- **Existing Behaviour:** `input_explorer.py` solves single-predicate `if` guards in isolation; `propagation_worker.py` lacks uniform `async`/`generator` handling; `os.environ` lookups in AST are not varied.
- **Current Limitation:** Off-by-one boundary shifts where `old` and `new` differ only at a narrow interval (`x == 10`) can be missed if constant sets don't overlap, `async def` caller propagation returns coroutine objects rather than awaited results, and env-dependent paths run only with empty env.
- **Proposed Behavioural Change:**
  1. Add `solve_differential_guards(fn_old, fn_new)` in `input_explorer.py`: collect branch predicates `(p_o, p_n)` with structural overlap and ask Z3 for models satisfying `(p_o != p_n)` or `negated(p_n)` at modified lines (`ORIGIN = STATISTICALLY_INFERRED`).
  2. Standardize `asyncio.run(...)` and bounded `itertools.islice(..., 32)` coroutine/generator materialization across `diff_runner.py` and `propagation_worker.py`.
  3. Extract literal `os.environ.get("KEY", ...)` / `os.getenv("KEY")` names from changed ASTs and inject up to 2 sandboxed env variants (`unset` vs non-empty marker) cleanly without touching host env.
- **Expected Benefit:** Sharpens boundary bug discovery, unlocks async/generator caller checks, and catches configuration-env regressions safely.
- **Verification Evidence Needed:** Off-by-one boundary bug found via Z3 guard difference; `async def` caller divergence captured; env-var toggle bug reproduced in sandbox.
- **Relevant Modules & Functions:**
  - `src/tracelens/semantic/input_explorer.py`, `src/tracelens/impact/propagation_worker.py`, `src/tracelens/semantic/diff_runner.py`
- **Risks & Performance:** Coroutine event loops or infinite generators can hang -> strict wall-clock timeouts in `OsSandbox`, bounded slice cap (`32` items), explicit note when truncated.
- **Tests Required:** Differential guard test (`x >= 10` -> `x > 10` with large constant), async callable + async caller test, generator yield difference, env-var toggle regression.

---

### IMP-7: Expectation Inference & Epistemic Classifier Upgrade (`classification.py`, `test_diff_validator.py`)
- **Existing Behaviour:** `classification.py:85-113` promotes `DIFFERENT` to `confirmed_regression` only via runtime/mutation/test failures. `test_diff_validator.py:213-216` requires `assertion_failure` and `DOCUMENTED_INTENT`.
- **Current Limitation:** In unfamiliar repos with zero supplied tests (or when runtime profiling wasn't requested), real crashes and contract breaks remain stuck as `unresolved_behavioural_difference`, while historical crash fixes (`KeyError`/`TypeError`) aren't validated cleanly.
- **Proposed Behavioural Change:**
  1. Introduce `ExpectationEvidence` extraction in `intent/` (`contract_miner.py`): gather non-test expectations strictly with provenance:
     - `ChangeIntentContract` (highest authority, `EXPLICIT_CONTRACT`).
     - Verified caller usage preconditions + explicit docstring `Raises:` / `:raises` / parameter type contract paired with **unexpected unhandled internal crash asymmetry** (`old` returns valid typed result, `new` raises unhandled `TypeError`/`KeyError`/`IndexError`/`ZeroDivisionError`/`AttributeError` on inputs matching the valid domain, never on out-of-contract `cross_type_probe:None` inputs!).
     - Explicit `assert` / invariant checks inside target or calling wrapper.
  2. Update `classification.py` (`compute_classification_summary`) to inspect `ExpectationEvidence` alongside runtime/mutation signals: confirm regression only when **(reproducible diff + applicable expectation + violation evidence + valid-origin reproducer)** all hold; emit `unresolved_behavioural_difference` whenever divergence lacks expectation proof.
  3. Upgrade `test_diff_validator.py` to support both `pytest` and `unittest` runners cleanly and classify pre-fix unhandled exceptions separately when corroborated by `INFERRED_INTENT` / documented failure patterns (marking `unittest_crash_fix` clearly without conflating with `assertion_failure`).
- **Expected Benefit:** Delivers actionable bug discovery in zero-test codebases while upholding a zero-tolerance policy against promoting mere differences or garbage-input crashes into false bug reports.
- **Verification Evidence Needed:** Zero-test repo commits exhibiting valid-input internal crashes -> `confirmed_regression` with `ExpectationEvidence`; intentional pure behavioural refactor without crash/contract violation -> `unresolved_behavioural_difference` / `intentional_change` (zero FP); garbage-input `None` probe crashing dynamically typed function -> NOT `confirmed_regression`.
- **Relevant Modules & Functions:**
  - `src/tracelens/intent/contract_miner.py` (new), `src/tracelens/intent/evaluator.py`
  - `src/tracelens/investigation/classification.py`, `src/tracelens/investigation/classification_signals.py`
  - `src/tracelens/history_intel/test_diff_validator.py`
- **Risks & Performance:** Highest false-positive risk in the programme -> enforce a strict multi-condition verifier (type-origin gating, documented exception exclusion, repeated-run stability check) and audit via adversarial non-regression tests.
- **Tests Required:** Adversarial non-regression suite (intentional ValueError validation added, intentional API change with updated docstring, cross-type `None` probe rejection), zero-test unhandled crash confirmation, `unittest` historical runner verification.

---

### IMP-8: Connect Patch Verification, Forward Caller Probing & Root-Cause Symptom Clustering
- **Existing Behaviour:** `patch_proposer.py:240` (`propose_and_verify_patch`) is disconnected from `src/tracelens/`; `_invert_single_expr` handles only affine expressions; `root_cause.py` groups propagation reports cleanly when Stage 3 runs.
- **Current Limitation:** Users receive single-line return-diff suggestions or no verified patch; complex callers with non-affine transformations produce `opaque_arg_mapping` instead of empirical caller checks; non-propagated mutation/expectation symptoms aren't unified unless Stage 3 runs with `--sandboxed-propagation`.
- **Proposed Behavioural Change:**
  1. Add **Forward Caller Exploration Fallback** in `propagation.py`: when backward witness inversion is `opaque` or `underconstrained`, run bounded caller exploration (`input_explorer`) inside Stage 3's batched sandbox wave with call-entry instrumentation confirming whether the changed callee was actually hit and diverged.
  2. Wire `propose_and_verify_patch` (opt-in `--verify-patches` or automatic when `confirmed_regression` + `allow_execution` + safe AST revert) cleanly in `stage_correlation.py`, keeping verification isolated in temporary snapshots.
  3. Extend `root_cause.py` to cluster findings per `(root_file, root_symbol/constant)` across all discovery signals (direct diff, caller divergence, expectation break, surviving mutants) without merging distinct root edits.
- **Expected Benefit:** Turns fragmented symptom outputs into coherent root-cause reports backed by verified reproducers and vetted repair candidates.
- **Verification Evidence Needed:** Caller with string/dict parsing hitting changed callee catches divergence even when backward Z3 inversion is opaque; verified patch passes witness + unaffected inputs + repo tests while flawed partial patch fails `verified_patch=False`.
- **Relevant Modules & Functions:**
  - `src/tracelens/impact/propagation.py`, `src/tracelens/impact/propagation_ast.py`
  - `src/tracelens/investigation/patch_proposer.py`, `src/tracelens/investigation/stage_correlation.py`
  - `src/tracelens/correlation/root_cause.py`
- **Risks & Performance:** Forward caller exploration adds sandbox calls -> keep strictly capped via `DiscoveryBudget` and batched inside existing `propagation_worker` waves.
- **Tests Required:** Forward-probed caller divergence test, multi-root separation test, end-to-end `investigate` patch verification pass & intentional flaw rejection test.

---

### IMP-9: Snapshot Caching & Configurable `DiscoveryBudget`
- **Existing Behaviour:** `analyze_caller_effects_pair` recomputes `ProjectGraph` and `ExtendedGraphIntel` on `old_tree` when omitted; AST parsing repeats across stages; exploration caps are scattered constants.
- **Proposed Behavioural Change:** Cache snapshot `(ProjectGraph, ExtendedGraphIntel, RepoEffectIndex, materialized_dir)` per `(repo, rev)` in `InvestigationContext` and introduce a typed `DiscoveryBudget` contract (max symbols, max inputs/callable, max callers/root, max repeats, per-job & total timeout) surfaced in CLI/JSON reports and honored deterministically.
- **Expected Benefit:** Keeps open-ended whole-repo discovery predictable, reproducible, and compatible with our fast CI runtime targets.
- **Relevant Modules & Functions:** `src/tracelens/contracts.py`, `src/tracelens/investigation/pipeline.py`, `src/tracelens/semantic/effect_scope.py`, `src/tracelens/cli_commands/investigate_cmds.py`.
- **Tests Required:** Determinism check across repeat runs, budget-exhaustion metadata test (reporting `UNKNOWN` with budget exhaustion noted rather than silent truncation), timing check verifying cached graphs avoid redundant parses.
