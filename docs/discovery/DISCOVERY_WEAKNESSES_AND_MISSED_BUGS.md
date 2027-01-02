# TraceLens — Discovery Weaknesses & Missed Bugs Catalogue

**Baseline:** `5782a67ac09d74357277a7d25d7402526c39acc2`  
Every weakness below maps an open-ended bug class to an **exact observed code path**, explains the current runtime/static behaviour, and defines the required behavioural fix.

---

## Weakness 1 — Cross-Module & Package-Relative Import Failures in Commit Diff & Reproducer Verification
- **Bug Class Missed:** Multi-file refactoring bugs, helper changes imported relatively (`from .helpers import ...`), sibling-module API breakage, cross-module behavioral regressions.
- **Observed Code Path:**
  - `src/tracelens/history_intel/commits.py:341-349` (`analyze_commit_diff`) calls `compare_callables_sandboxed(old_src, new_src, func_name=edit.symbol_new, ...)` without passing `package_old_dir`, `package_new_dir`, or `module_name` (even though `src/tracelens/semantic/diff_runner.py:420-425` already accepts those parameters!).
  - `src/tracelens/investigation/stage_runtime_semantic.py:175-186` (`_process_commit_diff_verdicts`) likewise calls `compare_callables_sandboxed(o_file_src, n_file_src, func_name=str(sym_new), ...)` without package dirs.
  - `src/tracelens/synthesis/repro_verifier.py:203-206` (`verify_reproducer`) writes only `mod_old.py` and `mod_new.py` into a temporary directory, never staging package siblings.
  - `src/tracelens/investigation/stage_source.py` (`_build_tree_diff`) only populates `old_tree_files` / `new_tree_files` for `ctx.changed_map`.
- **Current Behaviour:** Inside `OsSandbox`, `_TIER2_WORKER_SCRIPT` / `_REPRO_WORKER_SCRIPT` fails during import (`ImportError: attempted relative import with no known parent package` or stale/missing helper imports), returning `UNSUPPORTED` / `executed=False`.
- **Fix Summary:** Build cached `base_rev`/`head_rev` snapshot trees in Stage 1 (`stage_source.py`), pass `package_old_dir`, `package_new_dir`, and `module_name` consistently from `commits.py`, `stage_runtime_semantic.py`, and `repro_verifier.py`.

---

## Weakness 2 — Complete Tier 2 & Propagation Blindness for Class Methods & Instance State
- **Bug Class Missed:** Regressions inside `Class.method`, `__init__`, `@property`, descriptors, inheritance overrides, and stateful objects with constructor arguments.
- **Observed Code Path:**
  - `src/tracelens/history_intel/commits.py:345`: `and "." not in edit.symbol_new` skips Tier 2 sandbox comparison for **every method** (`Class.method`), even zero-arg methods that `diff_runner.py` already handles.
  - `src/tracelens/investigation/stage_runtime_semantic.py:175, 193-204, 226-267`: Same `"." not in str(...)` filter skips structural method edits, AND `_process_commit_diff_verdicts:172` skips Tier 2 completely when `mined_dom is None` (which happens whenever `--run-runtime` is off and no prior runs exist).
  - `src/tracelens/semantic/diff_runner.py:165-182` (`_supports_zero_arg_instance`): Blocks any class whose `__init__` requires arguments, defines custom `__new__`, or inherits from external base classes (`diff_runner.py:439`).
  - `src/tracelens/impact/propagation_worker.py:89-91`: Coordinator explicitly raises `TypeError(f'Unsupported instance method {owner_cls}.{fn_name}')` when `method_kind == 'instance'`.
  - `src/tracelens/semantic/cfg_extract.py:67-68`: Raises `UnsupportedConstructError("Mutating 'self.<attr>' is not supported.")` and rejects `self.method()` calls (`lines 60-61`).
- **Current Behaviour:** Virtually all object-oriented Python code returns `UNSUPPORTED` or is skipped by propagation.
- **Fix Summary:** Lift `"." not in symbol` and `mined_dom is not None` gates; implement AST/factory-driven `ObjectBlueprint` constructor hydration in `input_explorer.py` -> `diff_runner.py` -> `propagation_worker.py`.

---

## Weakness 3 — Return-Value-Only Differential Oracles Miss In-Place State Mutations & Order Sensitivity
- **Bug Class Missed:** Function modifies passed-in `list`/`dict`/object (`items.sort()`, `cfg.update(...)`), mutates `self` fields without returning them (returning `None`), corrupts shared mutable default arguments (`def f(cache={})`), or leaks module-level global caches across calls.
- **Observed Code Path:**
  - `src/tracelens/semantic/diff_runner.py` (`_TIER2_WORKER_SCRIPT`), `src/tracelens/synthesis/repro_verifier.py:55-82`, `src/tracelens/impact/propagation_compare.py`, and `src/tracelens/investigation/patch_proposer.py:50-71`: Workers deep-copy inputs (`copy.deepcopy`), invoke the target once, and compare only `{val_token, exc_type, exc_msg, stdout, stderr}`.
  - Pre-call vs post-call input argument states, `self.__dict__` snapshots, module globals mutated by the function, and multi-call ordering (`f(a); f(b)` vs `f(b); f(a)`) are never serialized or compared.
- **Current Behaviour:** An old implementation that mutated `items` in place vs a new implementation returning a copy (or dropping a mutation on `self.dirty = True` while both return `None`) is classified as non-divergent (`EQUAL` / no witness)!
- **Fix Summary:** Extend sandbox workers to snapshot encoded tokens of (a) mutable arguments before vs after call, (b) `self.__dict__` before vs after call, (c) captured Python `warnings`, and (d) bounded 2-step call-sequence probes for stateful functions/methods.

---

## Weakness 4 — Module-Level Constants, Config Schemas & Unchanged Callers Ignored as Propagation Roots
- **Bug Class Missed:** Changing a module-level constant (`DEFAULT_TIMEOUT = 10` -> `0`), regex pattern (`_TOKEN_RE`), lookup table, class attribute default, or environment variable default breaks unchanged callers downstream.
- **Observed Code Path:**
  - `src/tracelens/impact/propagation.py:255`: `_collect_root_plans` builds Stage 3 propagation seeds solely from `semantic_verdicts` matching callables.
  - `src/tracelens/investigation/stage_history_validation.py` triggers `<module>` validation only when `intent_rec.test_specs` is non-empty.
  - `src/tracelens/source/graph.py:829-915` (`compute_change_impact`): Maps module-level line edits to the `module` symbol and propagates graph impact, yet Stage 3 does not run differential caller execution when the changed entity is a module constant rather than a callable.
- **Current Behaviour:** Static impact may list the caller file, but no differential behavioural verification, witness inversion, or root-cause group is produced for unchanged callers reading modified constants/configs.
- **Fix Summary:** Detect top-level constant/config/class-attribute AST value edits in `ast_diff.py` / `commits.py` and emit constant-root plans into `propagation.py` targeting direct callable readers resolved via `ProjectGraph.refs`.

---

## Weakness 5 — Over-Constrained Static Effect Blocker Inside Network-Isolated Sandboxes
- **Bug Class Missed:** Pure computation inside modules whose import path or helper functions use `importlib.metadata.version()`, `getattr(obj, field)`, dynamic dispatch tables, or non-trivial stdlib introspection.
- **Observed Code Path:**
  - `src/tracelens/semantic/effect_rules.py:21, 139-160`: `BLOCKING_EFFECT_KINDS = frozenset({EffectKind.EXTERNAL_IO, EffectKind.IMPORT_EFFECT, EffectKind.DYNAMIC_CODE})`; `"importlib"` is in `DANGEROUS_MODULES`, and `"getattr"` / `"setattr"` trigger `DYNAMIC_CODE`.
  - `src/tracelens/semantic/effect_scope.py:114-142` & `199-243`: Any transitive import-time reference to `importlib` or `getattr` sets `has_blocking_sinks = True` on every function in the module.
  - `src/tracelens/semantic/diff_runner.py` & `src/tracelens/history_intel/fix_validator.py:390-416`: Abort sandbox execution unconditionally whenever `has_blocking_sinks` is true.
- **Current Behaviour:** Real-world packages (e.g., packages fetching `__version__` via `importlib.metadata` or dispatching handlers via `getattr`) cannot be dynamically tested even inside Bubblewrap (`--unshare-net`, read-only mounts, temp scratch).
- **Fix Summary:** Refine `effect_rules.py` and execution gating inside verified `OsSandbox`: distinguish genuine external/destructive sinks (`subprocess`, `socket`, `ctypes`, FS writes) from read-only introspection (`importlib.metadata`, `getattr`, `hasattr`); allow sandboxed differential execution with explicit `DYNAMIC_CODE` uncertainty recorded instead of claiming proof (`EQUIVALENT` forbidden without full safety).

---

## Weakness 6 — Heavy Dependence on Supplied Tests for Classification & Historical Fix Validation
- **Bug Class Missed:** Bugs in zero-test modules, untested edge cases, new code lacking regression tests, or bug-fix commits where pre-fix code raised an unhandled exception without an assertion failure test.
- **Observed Code Path:**
  - `src/tracelens/investigation/classification.py:85-113`: A `DIFFERENT` semantic verdict becomes `confirmed_regression` only when corroborated by `rt_sig` (requires `--run-runtime` + `--entry` or existing failing run), `survived_diff` (requires `--run-mutation` + passing/present test suite), or `baseline_tests_failed`. Without supplied tests or `--run-runtime`, **every valid difference falls into `unresolved_behavioural_difference`**.
  - `src/tracelens/investigation/stage_mutation_synth.py:55-58`: Aborts mutation phase when `tests/` is absent; lines `86-90` abort when baseline tests fail.
  - `src/tracelens/history_intel/test_diff_validator.py:213-216`: `old_assertion_fail = deterministic and old_outcome == "assertion_failure"` and `validated = bool(old_assertion_fail and new_pass and has_doc_intent)`. Pre-fix unhandled crashes (`TypeError`, `KeyError`) or bug fixes lacking `DOCUMENTED_INTENT` keywords in the commit message are excluded from validation, and `_HIST_TEST_WORKER` assumes `pytest.main`.
- **Fix Summary:** Add an **Expectation & Crash-Asymmetry Evidence Layer** (using explicit contracts, `raises`/docstring invariants, valid caller-domain unhandled exceptions, and differential invariants) without degrading epistemic rigor (`DIFFERENT` alone still never auto-promotes to `confirmed_regression`!). Support `unittest` discovery alongside `pytest` in `_HIST_TEST_WORKER` and distinguish intentional crash-to-guard fixes accurately.

---

## Weakness 7 — Shallow Input Domain & Boundary Synthesis (Missing Domain Constraints, Complex Types & Guards)
- **Bug Class Missed:** Bugs triggered only by multi-field constraints (`start > end`), structured dicts/lists with domain keys, unicode/whitespace/path edge cases, malformed inputs exercising validation branches, or float/bool vs int confusion.
- **Observed Code Path:**
  - `src/tracelens/semantic/input_explorer.py:34-99, 101-179`: `_values_with_reasons` tests fixed lists (`[0, 1, -1, 2]`, `["", "a", " a "]`, `[{"a": 1}]`) plus single-branch AST constants (`-10000..10000`). `_solve_guard_model` (`lines 166-179`) solves single `if` conditions in isolation (falling back to `"int"` when annotation is complex/custom) rather than solving **differential reachability (`old_guard XOR new_guard`)** or path conjunctions across statements.
  - `src/tracelens/semantic/grammar.py:9-19, 129-145`: Formal symbolic engine rejects `/`, `**`, bitops, `float`, comprehensions, f-strings, slicing edge cases unless already handled; untyped or custom-typed parameters fall back to arbitrary `[-1, 0, 1, "", None]`, producing noisy `TypeError` differences on invalid input shapes.
- **Fix Summary:** Distinguish valid-domain candidate synthesis (driven by AST guards, callers in `ProjectGraph`, type annotations, default values, and factory return values) from negative/boundary probes, solve differential path conditions (`cond_old != cond_new`) with Z3, and record strict `InputOrigin` per case so out-of-domain `None` probes never misclassify as contract violations.

---

## Weakness 8 — Decorators, Async Coroutines, Generators, Closures & Unbounded Higher-Order Patterns
- **Bug Class Missed:** Faulty retry/auth/cache decorators, changed coroutine `async def` error handling or early `return` vs `await`, generator exhaustion/early `StopIteration` differences, closure late-binding bugs.
- **Observed Code Path:**
  - `src/tracelens/semantic/cfg_extract.py:52-55`: Explicitly raises `UnsupportedConstructError` on any `Yield`, `YieldFrom`, or `Await`.
  - `src/tracelens/semantic/cfg_extract.py:81-84` & `cfg_models.py:21`: Only `{"staticmethod", "classmethod", "property"}` decorators are allowed in formal lifting; `@functools.wraps`, `@lru_cache`, or custom decorators reject CFG lifting.
  - `src/tracelens/semantic/diff_runner.py` & `src/tracelens/impact/propagation_worker.py`: Do not wrap generator materialization or `asyncio.run` uniformly across all workers (`repro_verifier.py:67-70` handles `iscoroutine`/`isgenerator`, whereas `propagation_worker.py` does not!).
- **Fix Summary:** Standardize async (`asyncio.run`), bounded generator materialization, and local decorator unwrapping/composition in Tier 2 and Stage 3 sandbox runners, while preserving `UNSUPPORTED` for formal `PROVEN` claims over concurrency/interleaving.

---

## Weakness 9 — Nondeterministic Call-Order & Environment/Time/Dict-Order Regressions
- **Bug Class Missed:** Bugs triggered only by sequential calls mutating shared state, hash-seed/set-iteration ordering, `locale`/`TZ`/env-var sensitivity, or context-manager cleanup failures (`__exit__`).
- **Observed Code Path:**
  - `src/tracelens/semantic/nondeterminism.py:63-110`: Compares repeated *isolated identical calls* (`repeat_runs` on one `witness`), which misses cross-call state contamination because each call in `diff_runner.py` executes cleanly.
  - `src/tracelens/runtime/tracer.py` & `src/tracelens/investigation/classification.py`: Do not track unclosed resources, `with` context exit exceptions, or altered `os.environ` dependencies detected in static diffs.
- **Fix Summary:** Add bounded sequential-pair sandbox checks when stateful patterns (`self.*`, module globals, mutable defaults `defaults` containing `list`/`dict`/`set`) exist in AST, and extract `os.environ.get` / `os.getenv` keys from changed ASTs as explicit sandbox env-override test configurations.

---

## Weakness 10 — Disconnected Patch Proposer & Non-Functional Multi-Line Patch Suggestions
- **Bug Class Missed:** Even when TraceLens discovers a concrete behavioral regression, it lacks automated end-to-end verification of a multi-statement/method fix proposal in default investigations.
- **Observed Code Path:**
  - `src/tracelens/investigation/patch_proposer.py:240` (`propose_and_verify_patch`) has **zero** callers in `src/tracelens/`.
  - `src/tracelens/investigation/reproducer.py:303-315` (`_build_patch_suggestion`) only formats `return {expr_new} -> return {expr_old}`, returning `""` whenever a function has multiple statements or `expr_old` is absent.
- **Fix Summary:** Wire `propose_and_verify_patch` (under explicit opt-in / sandbox budget in `stage_correlation.py`) supporting AST-level hunk revert / guard repair candidates and verifying against triggering witnesses, non-divergent inputs, and repo tests inside temporary isolated sandboxes.

---

## Weakness 11 — Unchecked Caller Inversion Over Complex Arguments & Forwarding Wrappers
- **Bug Class Missed:** Changed callee takes derived/transformed inputs from an unchanged caller (e.g., `caller` parses string/dict and forwards `parsed.count` or `x.strip()`), where backward inversion currently fails to construct a caller input.
- **Observed Code Path:**
  - `src/tracelens/impact/propagation_ast.py:55-76` (`_invert_single_expr`): Handles only direct names, constants, and single-variable integer affine `+, -, *`.
  - `src/tracelens/impact/propagation_cfg.py:67` (`_expand_wrapper`): Stops at helper depth 2 and rejects variadic wrappers or intermediate non-Z3 transforms (`string split`, dataclass packing).
- **Fix Summary:** Combine symbolic backward inversion (Tier A/B) with **forward caller exploration** in `propagation.py`: when backward witness inversion is `underconstrained` or `opaque`, drive the caller directly with guided `input_explorer` / `ObjectBlueprint` inputs constructed from the caller's own signature and record trace observations showing whether execution actually reached the changed callee and diverged!

---

## Weakness 12 — Redundant Static Recomputation Limiting Exploration Depth
- **Bug Class Missed:** Deep multi-file investigations time out or truncate before inspecting downstream callers/historical commits because each stage re-parses and re-builds graphs independently.
- **Observed Code Path:**
  - `src/tracelens/semantic/effect_scope.py:249-256` rebuilds `ProjectGraph` + `ExtendedGraphIntel` for `old_tree` inside caller loops when `old_graph` isn't passed.
  - `_extract_callables`, `ast_diff`, and `signature` helpers re-parse files redundantly across `commits.py`, `stage_runtime_semantic.py`, and `propagation.py`.
- **Fix Summary:** Introduce snapshot-level shared AST/Graph/Effect caches in `InvestigationContext` alongside deterministic `DiscoveryBudget` bounds.
