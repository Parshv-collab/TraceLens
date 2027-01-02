# TraceLens — Open-Ended Discovery Pipeline Architecture

**Baseline:** `5782a67ac09d74357277a7d25d7402526c39acc2`  
**Design Principle:** Combine eight complementary analysis layers under strict epistemic gates (`PROVEN`, `EXPERIMENTALLY_OBSERVED`, `INFERRED`, `UNKNOWN`, `UNSUPPORTED`), using isolated `OsSandbox` verification and root-cause grouping while never inventing proof or fabricating bug claims.

---

## 1. Layered Architectural Overview

```text
+------------------------------------------------------------------------------+
| Layer 1: Whole-Repository Snapshot & Structural Diff                         |
| - Full old/new tree indices (not changed_map only)                           |
| - Functions, methods, classes, decorators, constants, config schemas         |
+--------------------------------------+---------------------------------------+
                                       v
+------------------------------------------------------------------------------+
| Layer 2: Dependency, Caller, Constant & Protocol Impact Graph                |
| - Call edges, MRO overrides, decorators, callbacks, constant/global readers  |
| - Unchanged callers of changed functions/constants/base classes              |
+--------------------------------------+---------------------------------------+
                                       v
+------------------------------------------------------------------------------+
| Layer 3: Contract, Precondition & Expectation Inference                      |
| - Explicit ChangeIntentContract -> docstrings/raises -> type/assert guards   |
| - Call-site argument domains (tagged with strict InputOrigin provenance)     |
+--------------------------------------+---------------------------------------+
                                       v
+------------------------------------------------------------------------------+
| Layer 4: Constructor, State & Guided Input Exploration                       |
| - Z3 boundary/differential guards + AST tokens + dataclass/class hydration   |
| - Order-sensitive call pairs & mutable object probes (bounded budgets)       |
+--------------------------------------+---------------------------------------+
                                       v
+--------------------------+---------------------------------------------------+
| Layer 5: Symbolic/CFG    | Layer 6: Package-Staged Differential Execution    |
| Formal Engine (Tier 1)   | (OsSandbox: old_root vs new_root, read-only repo) |
| - Z3 proof or model +    | - Captures return, exc, stdout/stderr, mutated    |
|   mandatory subprocess   |   args, self.__dict__, globals delta, repeats     |
|   replay verification    | - Dynamic reflection allowed with uncertainty tag |
+-------------+------------+---------------------------+-----------------------+
              |                                        |
              +-------------------+--------------------+
                                  v
+------------------------------------------------------------------------------+
| Layer 7: Whole-Repo Caller Propagation & Isolated Patch/Repro Verification   |
| - Batched OsSandbox waves (functions, classmethods, hydrated instance meths) |
| - Package-staged verify_reproducer + opt-in multi-check patch verification   |
+--------------------------------------+---------------------------------------+
                                       v
+------------------------------------------------------------------------------+
| Layer 8: Expectation-Backed Classification & Root-Cause Clustering           |
| - Strict gate: diff + applicable expectation + violation + repro + impact    |
| - Clusters caller symptoms, mutant gaps & diffs by causal edit               |
+------------------------------------------------------------------------------+
```

---

## 2. Layer-by-Layer Design

### Layer 1: Unified Multi-Revision Package & Structural Model
- **Change from current code:** `stage_source.py` currently builds `old_tree_files` / `new_tree_files` only from `ctx.changed_map`. Stage 1 will expose a lightweight, immutable **RevisionSnapshotIndex** for `base_rev` and `head_rev` (using existing batched Git object access from Stage 3.1 P0), plus structural edits covering:
  - Functions & async functions
  - Class methods, `@property`, `@classmethod`, `@staticmethod`, descriptors
  - Module-level constants, configuration dictionaries, and class-level default attributes
- **Graph caching:** Cache `ProjectGraph` and `ExtendedGraphIntel` per `(revision_id, root)` in `InvestigationContext` so Stages 2, 3, and 5 share one parse rather than rebuilding per caller (`effect_scope.py:249-256`).

### Layer 2: Extended Dependency, Constant & Protocol Impact Analysis
- Extend `compute_change_impact` (`src/tracelens/source/graph.py:829`) and Stage 3 `_collect_root_plans` (`src/tracelens/impact/propagation.py:255`) beyond `semantic_verdicts` keys:
  - **Constant/Config Readers:** Changed module assignments (`SYMBOL = ...`) seed propagation to functions/methods whose resolved `refs` include that constant, enabling differential caller runs between `old_root` and `new_root`.
  - **Inheritance & Decorator Edges:** Changes to base-class methods or decorators propagate to subclass methods and decorated targets using existing MRO and `decorator_edges` in `ExtendedGraphIntel`.
  - **Dynamic Dispatch Boundaries:** Maintain explicit `STATIC_REFERENCE`, `POSSIBLE_INVOCATION`, and `UNRESOLVED_DYNAMIC` distinctions without fabricating edges.

### Layer 3: Contract & Expectation Evidence Model (`ExpectationEvidence`)
A core requirement of Stage 4/Open-Ended Discovery is that **a behavioural difference is not automatically a bug**. Layer 3 produces typed, origin-tagged expectation records without over-claiming authority:

| Expectation Source | Epistemic Tag | Can Confirm `confirmed_regression` Without Supplied Tests? |
|---|---|---|
| `ChangeIntentContract` requirement / postcondition failure | `EXPLICIT_CONTRACT` (`EXPERIMENTALLY_OBSERVED` / `PROVEN`) | **Yes** (contract explicitly violated) |
| Docstring / specification / `assert` / `raises` contract + failing reproducer | `INFERRED` (`EXPERIMENTALLY_OBSERVED` diff) | **Conditional:** Only with verifiable explicit invariant violation or unhandled crash on contract-valid domain; otherwise `unresolved_behavioural_difference` |
| Pre-fix succeeds cleanly on type- & invariant-valid caller/annotated domain; post-fix raises unhandled internal error (`ZeroDivisionError`, `IndexError`, `KeyError`, `AttributeError`, `TypeError` inside body) | `EXPERIMENTALLY_OBSERVED` (Crash-Asymmetry Signal) | **Yes, when gated:** Requires (a) input matches valid domain/caller-observed args (not arbitrary garbage `None` probes), (b) exception is unhandled & undocumented, (c) reproducible in `OsSandbox` |
| Bare return-value shift without contract, crash asymmetry, or test evidence | `EXPERIMENTALLY_OBSERVED` | **No** -> remains `unresolved_behavioural_difference` |
| Heuristic inferred bounds / undocumented edge probes | `STATISTICALLY_INFERRED` | **No** -> remains `unresolved_behavioural_difference` |

### Layer 4: Constructor-Aware, Stateful & Constraint-Guided Input Synthesis
Augments `explore_callable_inputs` (`src/tracelens/semantic/input_explorer.py`) with bounded, provenance-preserving synthesizers:
1. **Differential Guard Solver (Z3):** Besides single-function branch guards, solve `(guard_old != guard_new)` and boundary shifts `(x < k_old)` vs `(x < k_new)` to surface boundary off-by-one defects directly (`-n`..`+n` around modified constants/conditions).
2. **Instance & Constructor Hydration (`ObjectBlueprint`):** Inspect target class `__init__` signatures, `@dataclass` / `NamedTuple` fields, module factory functions, and `self.attr` reads from AST:
   - Construct bounded candidate instances (e.g., valid defaults + AST-seeded constructor args + empty/populated collection attributes) serialized as structured blueprints rather than raw pickle/code injection.
   - Lift `_supports_zero_arg_instance` (`diff_runner.py:165`) and `propagation_worker.py:90` (`if method_kind == 'instance': raise TypeError`) so instance methods can execute safely inside `OsSandbox` using explicit constructor provenance!
   - If constructors depend on external resources/unresolvable types, tag `UNEXECUTABLE` / `UNSUPPORTED` honestly.
3. **Stateful Call Sequences:** For classes and stateful module functions (default mutable args, caches), synthesize short 2-step sequences (`[op(a), op(b)]` and swapped order `[op(b), op(a)]`) to expose order-dependent and shared-state defects.
4. **Configurable Budgets (`DiscoveryBudget`):** Bound max targets per investigation, max inputs per callable (`<= 24`), max constructor depth (`<= 2`), Z3 query timeout (`200ms`), and repeat runs (`n=2..3` when stability suspected).

### Layer 5 & 6: Complementary Symbolic Engine + Package-Staged `OsSandbox` Differential Executor
- **Strict Complementarity:**
  - Use **Symbolic / CFG (`Layer 5`)** when constructs fit `grammar.py` & `cfg_models.py` (extended cleanly for simple arithmetic/guards) to get formal `EQUIVALENT` proofs (`PROVEN`) or Z3-guided witnesses (`SOLVER_DERIVED` -> verified by subprocess replay).
  - Seamlessly dispatch **all unsupported or `"." in symbol` edits** (methods, decorators, async/generators, cross-module helpers, module constant readers) to **Package-Staged Tier 2 (`Layer 6`)** inside `OsSandbox`, eliminating the `"." not in sym` and `mined_dom is not None` gates.
- **Full Package Mounting inside `OsSandbox`:**
  - Stage complete `old_root` and `new_root` trees under separate read-only Bubblewrap mounts (`/sandbox/old_pkg`, `/sandbox/new_pkg`) for `diff_runner.py`, `fix_validator.py`, `repro_verifier.py`, and `propagation.py`.
  - Remove brittle single-file `mod_old.py`/`mod_new.py` rewriting when package structure exists; preserve `--unshare-net`, read-only source mounts, clean env, and PID/tree cleanup.
- **Policy-Aware Effect Gate (`SandboxSafe` vs `HostUnsafe`):**
  - Keep `allow_execution=False` fail-closed (no execution anywhere).
  - Inside verified `OsSandbox`, allow read-only Python introspection (`importlib.metadata`, `getattr`, `inspect`, module-level constants) and unresolved internal dynamic callbacks to execute, **recording `EffectFinding` uncertainty metadata**. Reserve execution abortion only for unavailable OS sandbox or hard timeout/crash limits. Any verdict over unresolved dynamic boundaries or uncompared global mutations remains conservative (`DIFFERENT` if observed outputs/states diverge deterministically across repeats; `UNKNOWN` if equal outputs with unverified dynamic/global effects).
- **Rich Differential State Oracle:**
  - Compare: (1) return value / yielded sequence / awaited value (strict typed encoder: `bool` vs `int`, `-0.0`, `NaN`, cyclic guards), (2) exception type & message, (3) `stdout` / `stderr` / Python `warnings`, (4) **mutated argument structures** (before vs after deep snapshot of mutable kwargs/posargs), (5) **mutated `self.__dict__` snapshots** for instance methods, (6) **step/allocation anomaly flag** under bounded repeated runs.

### Layer 7: Whole-Repo Propagation & Closed-Loop Reproducer/Patch Verification
- Caller propagation (`propagation.py`, `propagation_worker.py`) runs batched waves supporting top-level functions, classmethods, staticmethods, hydrated instance methods, and unchanged callers of changed constants/classes.
- Reproducer construction & verification (`reproducer.py`, `repro_verifier.py`) stages complete package snapshots (`old_root`/`new_root`) and supports constructor/state setup in standalone repro scripts.
- **Candidate Patch Verification (`patch_proposer.py`):** Wire opt-in or auto-bounded synthesis & verification into `stage_correlation.py` when regressions are confirmed and execution is authorized, strictly verifying candidate patches against triggering witnesses, unaffected inputs, sibling regression cases, and existing tests inside isolated temporary sandboxes (original repo untouched).

### Layer 8: Evidence-Backed Classification & Root-Cause Clustering
- **`classification.py` upgrades:** Emit clear epistemic statuses on every finding; promote `DIFFERENT` to `confirmed_regression` only when a justified expectation (`EXPLICIT_CONTRACT`, failing existing/synthesized regression assertion, surviving semantic mutant, or verified crash-asymmetry on valid domain) is violated; classify valid intentional changes accurately; keep bare uncorroborated shifts as `unresolved_behavioural_difference`.
- **Root-Cause Grouping (`correlation/root_cause.py`):** Aggregate downstream caller divergences, direct callable/constant diffs, surviving mutants, and state-mutation symptoms under the single causal root `(file, symbol_or_constant)` while preserving separate groups when distinct root edits converge on one shared caller.

---

## 3. Epistemic Invariants Preserved

1. **No Proof Inflation:** Dynamic sampling (even across 24 inputs) NEVER emits `PROVEN`; it emits `EXPERIMENTALLY_OBSERVED`. `PROVEN` remains restricted to formal symbolic/P4 CFG proof gates (`propagation_proof.py`).
2. **No Hypothesis Promotion:** `INFERRED` expectations and `STATISTICALLY_INFERRED` inputs remain labeled with their provenance (`InputOrigin`) in JSON, HTML, PDF, and SARIF outputs (`reporting/evidence_contract.py`).
3. **No Silent Host Fallback:** When `OsSandbox` (`bwrap`) is unavailable or `allow_execution=False`, execution stays blocked and findings report `UNSUPPORTED` / `UNKNOWN` honestly.
4. **Nondeterminism Gate:** Repeated-run instability (`UNSTABLE_OLD`, `UNSTABLE_NEW`, `BOTH_UNSTABLE` in `semantic/nondeterminism.py`) blocks `confirmed_regression` on single-sample divergence and preserves explicit uncertainty.
