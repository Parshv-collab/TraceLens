# TraceLens — Freebuff D-01 to D-12 Remediation Programme: Engineering Design

**Target Repository:** `/home/parshv-chandaria/Documents/TraceLens-Platform`  
**Baseline Commit Reviewed:** `97e7a3bfab2297c00bb773c611654b1e2277a606` (`97e7a3b`, `main == origin/main`)  
**Mode:** Engineering Investigation & Remediation Design Only (no production edits yet)

---

## 1. Executive Summary

An independent reconciliation of Freebuff's 12 adversarial findings (**D-01** through **D-12**) against commit `97e7a3b` confirmed **11 defects still present** and **1 defect partially mitigated on Bubblewrap hosts (D-05)**, with **none** fully resolved in core subsystems outside P4.

This document specifies a cohesive, four-batch remediation programme (**Batch A: Core Semantic Correctness → Batch B: Execution & Evidence Integrity → Batch C: Witnesses, Reproducers & Python Coverage → Batch D: Reporting & Transparency**) designed to eliminate false `EQUIVALENT` proofs, policy breaches, stale regression attribution, analyzer crashes, invalid reproducers, and silent truncation without reducing TraceLens's capability scope or weakening `PROVEN` / `EXPERIMENTALLY_OBSERVED` / `INFERRED` / `UNKNOWN` / `UNSUPPORTED` / `ERROR` epistemic boundaries.

---

## 2. Current Status of All 12 Findings (Reconciled on `97e7a3b`)

| ID | Severity | Status on `97e7a3b` | Verified Behaviour on `97e7a3b` |
|---|---|---|---|
| **D-01** | Critical | Confirmed and still present | `y = x < s; return 0` vs `return 0` (`x: int, s: str`) returns `EQUIVALENT` in both `compare_functions` and `compare_functions_cfg`. |
| **D-02** | High | Confirmed and still present | `def f(s: str): return s * 0` vs `return 0` returns `EQUIVALENT` in `compare_functions`, `compare_functions_cfg`, and `run_investigation`. |
| **D-03** | High | Confirmed and still present | `run_investigation(..., read_only=True)` executes module top-level `time.sleep(1.2)` via Tier-2 `sandbox-diff` (`1.42s`). |
| **D-04** | High | Confirmed and still present | Old-revision failing `.tracelens/runs/run-0001.json` causes a bug-fix commit to be classified as `confirmed_regression: 1`. |
| **D-05** | High | Partially fixed (mitigated by `bwrap`) | `tracer.py:702-725` still lacks `start_new_session`/`killpg` and uses unbounded `proc.communicate()` at line 724; on this `bwrap` host `run_traced` timed out at `0.62s`. |
| **D-06** | High | Confirmed and still present | `compare_functions_cfg` raises uncaught `MemoryError` on `range(1000000000000)` and `ValueError` on `range(0, 5, 0)`. |
| **D-07a** | High | Confirmed and still present | `_build_repro_script` emits `SyntaxError` on exception reprs with quotes and checks `assert repr(result) == ...`. |
| **D-07b** | High | Confirmed and still present | `def total(price, qty): ...` yields `DIFFERENT` with `verified_witness={'qty': 0}`, omitting required `price`. |
| **D-08** | Medium | Confirmed and still present | `def f(x, /)` vs `def f(x)` returns `EQUIVALENT`; class base swap `Widget(BaseA)` -> `Widget(BaseB)` emits `0` verdicts. |
| **D-09** | Medium | Confirmed and still present | `raise ValueError('old')` vs `'new'` -> `EQUIVALENT`; `raise ValueError(x)` vs `ValueError(x+1)` -> `UNKNOWN`; `1//0` vs `2//0` -> `EQUIVALENT`. |
| **D-10** | Medium | Confirmed and still present | 25 callers -> `caller_impacts=16` with `limitations=()` (`[:16]` cap in `propagation.py`, `max_hops=4` in `propagation_bfs.py`). |
| **D-11** | Low | Confirmed and still present | `RedactionPolicy().is_sensitive_name('author') == True`; `redact_structure` redacts `author_name`/`author_date`/`author_email`. |
| **D-12** | Low | Confirmed and still present | `render_sarif` emits raw unencoded `artifactLocation.uri = 'pkg/a<img src=x>.py'`. |

---

## 3. Root-Cause Analysis, Affected Modules & Proposed Changes

### Batch A — Core Semantic Correctness

#### D-01: Potentially Raising Expressions Dropped During Lifting
- **Simple English:** TraceLens currently assumes expressions like `x < s`, `-s`, `x + s`, or `1 in x` can never crash. When a variable is assigned and then overwritten or ignored (`y = x < s; return 0`), TraceLens throws that line away and wrongly claims the function is equivalent to `return 0`, even though Python raises `TypeError`. The fix makes TraceLens recognise all expressions that can fail in Python so they are never silently dropped.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `_expr_may_raise` (`src/tracelens/semantic/function_lift.py:45-52`) and `_has_implicit_exc_expr` (`src/tracelens/semantic/cfg_lifter_stmt.py:21-26`) only flag `Call`, `Subscript`, `Attribute`, and `BinOp(Div/FloorDiv/Mod/Pow)`. `Compare` (including `In`/`NotIn`), `UnaryOp`, and `BinOp(Add/Sub/Mult)` are treated as non-raising, allowing `_ensure_raising_rhs_live` (`function_lift.py:119-127`) and `_lift_assign` (`cfg_lifter_stmt.py:30-44`) to drop dead raising assignments.
  - **Proposed Change:** Extract a shared helper `expr_may_raise_in_python(node, domain_types)` (used by both `function_lift.py` and `cfg_lifter_stmt.py`) that treats `Compare` (`<, <=, >, >=, in, not in`), `UnaryOp` (`UAdd/USub/Invert`), and `BinOp` (`Add/Sub/Mult/Div/FloorDiv/Mod/Pow/Bit*`) as potentially raising unless operand types are statically known and compatible (e.g., both operands provably `int` in `DomainAssumption.var_types` for `Add/Sub/Mult` and comparisons). In `cfg_lifter_stmt.py`, when `_has_implicit_exc_expr(st.value)` is true, record a conservative implicit-exception outcome or mark `has_implicit_try_catch = True` and preserve the raising check rather than dropping unused assignments; in `function_lift.py`, raise `UnsupportedFunctionError` so CFG/bounded analysis handles it without false `EQUIVALENT`.
  - **Expected Behaviour:** `y = x < s; return 0` vs `return 0` with `x: int, s: str` is no longer dropped; CFG/solver detects `TypeError` divergence (`DIFFERENT` with witness `{"x": 0, "s": ""}`) or returns `UNKNOWN` when unmodelled, never false `EQUIVALENT`.

#### D-02: Python Type Annotations Ignored & Untyped Parameters Defaulted to `Int`
- **Simple English:** When a function says `def f(s: str): return s * 0`, TraceLens ignores `: str` and assumes `s` is an integer, proving `s * 0 == 0` in Z3 even though `"" * 0` is `""` in Python. While P4 (`97e7a3b`) already stopped annotation-only narrowing for `PROVEN`, the core semantic engine still defaults untyped variables to `int`. The fix extracts parameter annotations, stops Z3 from assuming untyped variables are `int`, and uses string/annotation-aware solving or `UNKNOWN` instead of false `EQUIVALENT`.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `lift_function` (`function_lift.py:212-241`) and `extract_function_node` (`cfg_extract.py:93-103`) discard `arg.annotation`. When `DomainAssumption.var_types` is empty, `build_z3_vars` (`solver.py:482-498`) defaults every untyped variable `vt is None` to `z3_mod.Int(v)` unless `is_str_container_enabled(assumptions)` is true.
  - **Proposed Change:**
    1. Parse supported scalar parameter annotations (`int`, `bool`, `str`) in `extract_function_node` and `lift_function` as **type hints** (`hinted_var_types`), separate from explicit `DomainAssumption.var_types` (keeping P4's strict rule that annotations alone never justify `PROVEN`).
    2. In `build_z3_vars` (`solver.py:482-498`), **never** silently default `vt is None` to `Int` for unbounded Z3 `EQUIVALENT` proofs unless `vt` is explicitly declared in `DomainAssumption.var_types` (or `hinted_var_types` is `int`/`bool`/`str` AND we explicitly note in `VerdictStatus` / `reason` that it is scoped to the annotated sort, OR return `None` from `build_z3_vars` when an annotation conflicts with `int`, e.g., `s: str` -> use `String` sort or `UNKNOWN` instead of `Int`!). Specifically, if a parameter has annotation `str` and `DomainAssumption.var_types` does not override it, `s` must be probed/solved as `str` (discovering `s * 0 == "" != 0` -> `DIFFERENT`) and **never** mapped to Z3 `Int`.
    3. For truly untyped parameters (`def f(x):` with empty `DomainAssumption.var_types`), `build_z3_vars` returns `None` (no unbounded Z3 `EQUIVALENT` over `Int`), falling back to bounded multi-type probing (`int`, `bool`, `str`, `None`) which reports `DIFFERENT` on divergence or `UNKNOWN` (domain unbounded) when no divergence is found.
  - **Expected Behaviour:** `def f(s: str): return s * 0` vs `return 0` returns `DIFFERENT` (witness `{"s": ""}`, `""` vs `0`), never false `EQUIVALENT` or `equivalent_refactor`.

#### D-09: Exception Messages & Arguments Ignored Across Symbolic and Runtime Analysis
- **Simple English:** TraceLens currently checks only the exception *type* (like `ValueError`) and throws away the error message or arguments. So `raise ValueError("old")` and `raise ValueError("new")` are marked equivalent. The fix compares exception types **and** safely serialised exception arguments/messages consistently, matching what P1 already does in sandboxed caller comparison.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `outcomes_diverge` (`solver.py:180-185`) splits exception strings on `":"` (`str(o1[1]).split(":", 1)[0]`), discarding everything after the exception class name. Meanwhile `raise ValueError(x)` vs `raise ValueError(x + 1)` falls into `UNKNOWN` due to incomplete exception-arg evaluation in CFG probes.
  - **Proposed Change:**
    1. Align `outcomes_diverge` (`solver.py:180-185`) and `eval_python_ast` (`solver.py:29-34`) to preserve structured exception outcomes `(exc_type, exc_args_or_repr)` rather than discarding after `":"`.
    2. Compare `(exc_type, exc_args)` deterministically (using JSON-serialisable primitive/collection equality when both are serialisable, returning `True` for divergence when types or args differ, and treating non-comparable custom exception args conservatively as `UNKNOWN` rather than `EQUIVALENT`).
    3. Support simple pure `raise ExcType(arg_expr)` outcome comparison in `cfg_compare.py` so `raise ValueError(x)` vs `raise ValueError(x + 1)` reports `DIFFERENT` with a concrete witness instead of `UNKNOWN`.
  - **Expected Behaviour:** `ValueError('old')` vs `ValueError('new')` and `ValueError(x)` vs `ValueError(x + 1)` both report `DIFFERENT`. `1 // 0` vs `2 // 0` (both raise `ZeroDivisionError("integer division or modulo by zero")` in Python) remains `EQUIVALENT` only when both type and message match, and `ZeroDivisionError` with differing messages is `DIFFERENT`.

---

### Batch B — Execution & Evidence Integrity

#### D-03: Read-Only / AST-Only Policy Enforcement
- **Simple English:** Even when a user runs `run_investigation(..., read_only=True)` with no execution flags, TraceLens silently runs target module code inside Bubblewrap during working-tree and commit semantic fallbacks—and then prints `"AST-only/static inspection default: runtime target execution not run"`. The fix enforces `ExecutionPolicy.allow_execution` and `read_only` strictly at every Tier-2 fallback site.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `resolve_execution_policy` (`path_utils.py:79-101`) sets `allow_execution=False` when no execution flags are passed, but:
    - `_process_working_tree_verdicts` (`stage_runtime_semantic.py:130-153`) unconditionally calls `compare_callables_sandboxed`.
    - `_process_commit_diff_verdicts` (`stage_runtime_semantic.py:91-124`) unconditionally calls `compare_callables_sandboxed` when `mined_dom` exists.
    - `run_semantic_history_stage` (`stage_runtime_semantic.py:223-240`) hardcodes `allow_sandbox_fallback=True` when calling `analyze_commit_diff`.
  - **Proposed Change:** Thread `allow_sandbox_fallback = bool(ctx.effective_policy.allow_execution and not ctx.read_only)` through `run_semantic_history_stage`, `_process_commit_diff_verdicts`, `_process_working_tree_verdicts`, and `analyze_commit_diff`. When Tier-2 fallback is skipped due to policy, append an explicit limitation (`"Tier-2 sandbox differential fallback skipped (AST-only/read-only policy)."`) and retain `UNSUPPORTED` / `UNKNOWN`.
  - **Expected Behaviour:** `run_investigation(repo, read_only=True)` performs zero target imports/execution, completes in milliseconds, and never contradicts its limitations.

#### D-04: Stale Stored Runtime Evidence Causing False `confirmed_regression`
- **Simple English:** If a repo has an old saved runtime failure in `.tracelens/runs/` from a previous buggy commit, TraceLens treats that old failure as proof that a brand-new bug-fix commit is a `confirmed_regression`. The fix checks the git revision and source fingerprint of stored runs so stale runs are excluded from current regression corroboration.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `load_runs` (`history.py:184-199`) loads all `.tracelens/runs/run-*.json` regardless of `fingerprint` or `git_revision`. `run_runtime_stage` (`stage_runtime_semantic.py:62-88`) appends all of them to `ctx.runtime_records`, and `extract_runtime_signals` (`classification_signals.py:32-57`) marks any failing run as `rt_reg_hit` in `classification.py`.
  - **Proposed Change:** In `run_runtime_stage`, partition `stored_runs` into `current_runs` (matching `ctx.head_rev` or `ctx.src.fingerprint` when available, or newly traced in the current run) vs `stale_runs`. Only pass `current_runs` to `ctx.runtime_records` for regression classification; record `stale_runs` in `ctx.extra_limitations` (e.g., `"Excluded N stale runtime record(s) from prior revisions/fingerprints."`). (Preserve `all_runs` separately if needed for domain mining or explicitly tag mined domains as historical.)
  - **Expected Behaviour:** A bug-fix commit with a stale failing run in `.tracelens/runs/` is classified as `unresolved_behavioural_difference` (not `confirmed_regression`), with a clear limitation noting the excluded stale run.

#### D-05: Tracer Process-Tree Timeout & Pipe Cleanup
- **Simple English:** On systems without Bubblewrap, if a traced script spawns a background child process that holds stdout/stderr open, TraceLens waits forever on `proc.communicate()` even after the timeout expires, and leaves detached child processes alive. The fix runs traced processes in their own process group, kills the entire group on timeout, and bounds the final pipe read.
- **Professional Technical Explanation:**
  - **Root Cause & Location:** `src/tracelens/runtime/tracer.py:702-725` spawns `Popen` without `start_new_session=True`, calls `proc.terminate()` / `proc.kill()` only on the direct PID, and calls unbounded `proc.communicate()` at line 724.
  - **Proposed Change:** Set `start_new_session=True` on `Popen` (Unix), on `TimeoutExpired` call `os.killpg(proc.pid, signal.SIGTERM)` then `os.killpg(proc.pid, signal.SIGKILL)` if `communicate(timeout=0.5)` expires, and bound the final `communicate(timeout=0.5)` (closing `proc.stdout`/`proc.stderr` and setting `missing_event_reasons.append("descendant_held_pipes_closed")` if pipes remain held). Also integrate `os.setpgrp` / `PR_SET_PDEATHSIG` cleanly with `make_posix_rlimit_preexec`.
  - **Expected Behaviour:** Bounded termination near `limits.timeout_s` even when Bubblewrap is unavailable and descendants hold pipes or detach.

#### D-06: Range Allocation & Analyzer Crashes on Valid Python Loops
- **Simple English:** Writing `for i in range(10**12):` causes TraceLens to try to build a trillion-element list in memory (`MemoryError`), and `range(0, 5, 0)` crashes with `ValueError`. The fix checks range size mathematically in O(1) before unrolling and catches invalid steps cleanly as `UNKNOWN`/`UNSUPPORTED`.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `_unroll_symbolic_range` (`cfg_loops.py:85-96`) calls `list(range(...))` on line 91 *before* checking `len(seq) <= lifter.max_iters`. `_resolve_symbolic_range` (`cfg_loops.py:60-82`) does not validate `step != 0` on constant ranges, and `compare_functions_cfg` (`cfg_compare.py:173-184`) does not catch `ValueError`/`MemoryError`.
  - **Proposed Change:** Replace `list(range(...))` with O(1) `r = range(*vals)`; if `r.step == 0` raise `UnsupportedConstructError("range() step must not be zero")`; check `len(r) <= lifter.max_iters` (using Python's O(1) `range.__len__`, handling `OverflowError` for huge bounds) and slice `itertools.islice(r, lifter.max_iters)` when capped. Catch `ValueError` and `MemoryError` in `compare_functions_cfg` as `UNSUPPORTED` / `UNKNOWN`.
  - **Expected Behaviour:** `range(1000000000000)` returns `UNKNOWN` (loop bound capped) instantaneously with O(1) memory; `range(0, 5, 0)` returns `UNSUPPORTED` without crashing.

---

### Batch C — Witnesses, Reproducers & Python Coverage

#### D-07a: Invalid Python in Exception Reproducers
- **Simple English:** When a bug involves an exception, the generated reproducer script puts unescaped quotes into an f-string (causing a `SyntaxError`) and tries to check `repr(result)` instead of checking that the exception was raised. The fix generates valid `pytest.raises(...)` / `try...except` blocks with properly escaped messages.
- **Professional Technical Explanation:**
  - **Root Cause & Location:** `_build_repro_script` (`reproducer.py:44-68`) embeds `expected = repr(replay.get("old_exception"))` unescaped inside `f'Regression: expected {expected}, ...'` and always emits `result = fn(...); assert repr(result) == ...`.
  - **Proposed Change:** Branch on whether `replay` records `old_exception` / `new_exception`:
    - If old raises and new returns (or vice versa), emit `try: result = fn(...)\nexcept <ExcType> as exc: ...` or `pytest.raises(<ExcType>)` asserting the expected exception type/message vs return value.
    - Format assertion failure messages using `json.dumps(...)` or safe `%r` formatting rather than raw interpolation inside single-quoted f-strings.
  - **Expected Behaviour:** Every generated `repro_script` passes `compile()` and `ast.parse()`, and accurately asserts exception vs return-value regressions.

#### D-07b: Incomplete Witnesses Missing Required Parameters
- **Simple English:** If a function has a parameter `price` that isn't used in the return expression (`def total(price, qty): return 10 if qty > 0 else 0`), TraceLens's witness `{"qty": 0}` omits `price`, so calling `total(qty=0)` crashes with `TypeError`. The fix ensures every required parameter is bound before labelling a witness verified.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `compare_functions` / `compare_functions_cfg` solve free variables of the lifted expression (`qty`), omitting unused required parameters (`price`). `_build_repro_script` (`reproducer.py:54`) passes `witness` directly as `**kwargs`.
  - **Proposed Change:**
    1. In `compare_functions` / `compare_functions_cfg` (`_verify_candidate`), bind all required parameters of the target callable signature (`posonly + args + kwonly` without defaults) using `DomainAssumption.var_types` defaults (e.g. `0` for `int`, `""` for `str`, `False` for `bool`, `None` otherwise) when missing from the expression's free variables, and validate the full callable call signature before setting `verified_witness`.
    2. Handle positional-only parameters in `_build_repro_script` by emitting positional args before keyword args (instead of `k=v` for positional-only params).
  - **Expected Behaviour:** Every `verified_witness` can actually invoke the target function without `TypeError: missing required positional argument`.

#### D-08: Positional-Only Parameters & Class-Header / Decorator Semantics
- **Simple English:** TraceLens currently ignores the `/` marker in `def f(x, /):` and throws away class base classes, metaclasses, and `@decorator` lines when analysing commits. So changing `Widget(BaseA)` to `Widget(BaseB)` or adding `@double` to a class produces zero warnings. The fix preserves positional-only boundaries and explicitly reports unmodelled class-header/decorator changes as `UNKNOWN`/`UNSUPPORTED` rather than silently ignoring them.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:**
    - `lift_function` (`function_lift.py:229`) and `extract_function_node` (`cfg_extract.py:93`) concatenate `posonlyargs + args` without preserving `len(posonlyargs)`.
    - `_extract_callables` (`commits.py:44-68`) walks only `FunctionDef`/`AsyncFunctionDef` inside `ClassDef`, dropping bases, keywords/metaclasses, decorators, and class-body statements. `_process_working_tree_verdicts` (`stage_runtime_semantic.py:139-154`) skips `ast_d.edits` whose symbols are not in `_extract_callables`.
  - **Proposed Change:**
    1. Track `posonly_count` in `LiftedFunction` and `ExtractedFunction`; if `posonly_count` differs between old and new (`def f(x, /)` vs `def f(x)`), report `DIFFERENT` (or `UNSUPPORTED` with reason `"Positional-only parameter boundary changed"`), never `EQUIVALENT`.
    2. In `stage_runtime_semantic.py` (`_process_working_tree_verdicts` & `_process_commit_diff_verdicts`), when `diff_ast_sources` reports a `ClassDef` or module-level edit whose symbol is not in `_extract_callables` (class base, metaclass, class decorator, or class attribute change), emit an explicit `SemanticVerdict(status=VerdictStatus.UNKNOWN, reason="Class header/base/decorator/body modified; static method-body lifting does not model class inheritance or decorators.")` so the change is never silently dropped.
  - **Expected Behaviour:** `def f(x, /)` vs `def f(x)` is never `EQUIVALENT`; class base/decorator/metaclass changes always produce explicit `UNKNOWN` findings (or `DIFFERENT` when Tier-2 execution is explicitly authorised).

---

### Batch D — Reporting & Transparency

#### D-10: Hidden Propagation Caps & Missing Alias/Indirect Disclosures
- **Simple English:** Propagation silently stops at 4 hops, 16 callers, and 12 reproducer callers without telling the user. A repo with 25 callers shows 16 and looks complete. The fix records exact truncation notices in `PropagationReport.limitations` whenever any cap is hit or indirect/alias edges exist.
- **Professional Technical Explanation:**
  - **Root Cause & Locations:** `collect_reverse_paths` (`propagation_bfs.py:40-63`) caps at `max_hops=4`; `_collect_root_plans` (`propagation.py:191`) slices `[:16]`; `_extract_propagated_callers` (`reproducer.py:116`) slices `[:12]`. None populate `PropagationReport.limitations`.
  - **Proposed Change:** Return truncation metadata `(paths, max_hops_hit, total_discovered)` from `collect_reverse_paths`, track `cap_16_hit` in `_collect_root_plans`, and populate `PropagationReport.limitations` with exact messages (e.g., `"Caller propagation truncated at 16 of 25 discovered callers"`, `"Reverse BFS stopped at max_hops=4"`). Surface `PropagationReport.limitations` in HTML, PDF, JSON, and `stage3_sections.py`.
  - **Expected Behaviour:** Blast-radius truncation is always visible to users and never masquerades as an exhaustive list.

#### D-11: Over-Broad Substring Redaction (`auth` -> `author*`)
- **Simple English:** Because `"auth"` is matched anywhere inside a name, fields like `author`, `author_name`, and `author_date` are wiped out as `[REDACTED]`. The fix matches secret keywords on word/token boundaries (like `auth_token` or `oauth`) so legitimate author metadata is preserved.
- **Professional Technical Explanation:**
  - **Root Cause & Location:** `RedactionPolicy.is_sensitive_name` (`security.py:181-183`) checks `any(word in lowered for word in self.secret_name_words)` with `"auth"` in `DEFAULT_SECRET_NAME_WORDS` (`security.py:25`).
  - **Proposed Change:** Split variable/field names on `[^a-z0-9]+` (or camelCase boundaries) and match exact tokens (`auth`, `token`, `secret`, `password`, `passwd`, `api_key`, `apikey`, `private_key`, `credential`, `passphrase`, `bearer`) or explicit compound suffixes/prefixes (`auth_token`, `auth_header`, `oauth`, `basic_auth`), so `author`, `author_name`, `author_date` do not match `auth`.
  - **Expected Behaviour:** `is_sensitive_name("author_name")` returns `False`, while `is_sensitive_name("auth_token")` and `is_sensitive_name("oauth_secret")` still return `True`.

#### D-12: Unencoded SARIF `artifactLocation.uri`
- **Simple English:** File paths containing spaces, `<`, `>`, or Unicode characters are written raw into SARIF `uri` fields instead of proper URI percent-encoding. The fix URI-encodes paths cleanly using `urllib.parse.quote`.
- **Professional Technical Explanation:**
  - **Root Cause & Location:** `src/tracelens/reporting/sarif.py:129, 147` (and location builders) emit `policy.redact_text(f.file)` verbatim.
  - **Proposed Change:** Add `_to_sarif_uri(path: str, policy: RedactionPolicy) -> str` using `urllib.parse.quote(posix_rel, safe="/:@-._~")` after path normalization and redaction.
  - **Expected Behaviour:** Valid SARIF v2.1.0 relative URI references for paths with spaces, `<img ...>`, `#`, `?`, and Unicode characters.

---

## 4. Cross-System Dependencies & Epistemic Preservation

- **Semantic -> Classification -> Reproducer (`D-01`, `D-02`, `D-07a/b`, `D-08`, `D-09`):** Fixing `function_lift.py`, `cfg_lifter_stmt.py`, and `solver.py` prevents false `EQUIVALENT` verdicts from propagating into `classification.py` (`equivalent_refactor`) and ensures `verified_witness` has complete parameter bindings for `reproducer.py`.
- **ExecutionPolicy -> Tier-2 -> Reporting (`D-03`, `D-04`):** Enforcing `allow_execution and not read_only` in `stage_runtime_semantic.py` aligns actual execution with `path_utils.py`, `README.md`, `THREAT_MODEL.md`, and `correlated_report.limitations`. Filtering stale runs in `run_runtime_stage` keeps `classification_signals.py` honest.
- **Epistemic Status Invariant:** All fixes strictly preserve the separation of `PROVEN` (P4 formal proof only), `EXPERIMENTALLY_OBSERVED` (sandboxed execution), `INFERRED`, `UNKNOWN`, `UNSUPPORTED`, and `ERROR`. Experimental probes are never promoted to `PROVEN`.

---

## 5. Regression-Test Design

1. **Batch A (`tests/unit/test_freebuff_semantic_remediation.py`):**
   - `D-01`: `y = x < s; return 0`, `y = -s`, `y = x + s`, `y = 1 in x` vs `return 0` (assert `DIFFERENT` or `UNKNOWN`, never `EQUIVALENT`); positive control `y = x + 1; return 0` with `x: int` remains `EQUIVALENT`.
   - `D-02`: `def f(s: str): return s * 0` vs `return 0` (direct + e2e `DIFFERENT`); `def f(x): return x * 0` vs `0` (`UNKNOWN` or `DIFFERENT`, never unbounded `EQUIVALENT`); positive control `x: int` with `DomainAssumption(var_types={"x": "int"})` still `EQUIVALENT`.
   - `D-09`: `raise ValueError('old')` vs `'new'`, `raise ValueError(x)` vs `ValueError(x + 1)`, `1 // 0` vs `2 // 0`.
2. **Batch B (`tests/security/test_freebuff_exec_and_history_remediation.py`):**
   - `D-03`: `read_only=True` with module `time.sleep(1.0)` + comprehension edit completes `< 0.5s`, zero execution, limitation recorded.
   - `D-04`: Stale failing `run-0001.json` + bug-fix commit -> zero `confirmed_regression`, limitation recorded.
   - `D-05`: Detached child holding pipe with `timeout_s=0.4` (tested with `OsSandbox` disabled/mocked unavailable as well as enabled) returns near `0.4s` with child killed.
   - `D-06`: `range(10**12)` and `range(0, 5, 0)` return `UNKNOWN`/`UNSUPPORTED` cleanly without `MemoryError`/`ValueError`.
3. **Batch C (`tests/integration/test_freebuff_repro_and_oop_remediation.py`):**
   - `D-07a`: Exception reproducers compile cleanly and assert `pytest.raises` / exception type.
   - `D-07b`: `total(price, qty)` witness binds `price` and `qty`; positional-only args emit positional call syntax.
   - `D-08`: `def f(x, /)` vs `def f(x)` not `EQUIVALENT`; class base swap & `@double` class decorator produce `UNKNOWN` findings instead of `0` verdicts.
4. **Batch D (`tests/unit/test_freebuff_reporting_remediation.py`):**
   - `D-10`: Fan-in 25 and 6-hop chain populate `PropagationReport.limitations` and render in HTML/PDF/JSON.
   - `D-11`: `author`, `author_name`, `author_date` preserved; `auth_token`, `oauth_secret` redacted.
   - `D-12`: Spaces, `<img ...>`, `#`, Unicode percent-encoded in SARIF `artifactLocation.uri`.

---

## 6. Risks, Compatibility & Recommended Implementation Order

- **Risks:** Tightening `_expr_may_raise` (`D-01`) and `build_z3_vars` (`D-02`) may shift some existing tests that relied on untyped `def f(x):` defaulting to `Int` from `EQUIVALENT` to `UNKNOWN` unless `DomainAssumption(var_types={"x": "int"})` is passed. Audit any affected tests individually—never weaken assertions without verifying intent.
- **Recommended Order:**
  1. **Batch A (`D-01`, `D-02`, `D-09`)** — Core semantic soundness first (highest impact on `EQUIVALENT` truthfulness).
  2. **Batch B (`D-03`, `D-04`, `D-05`, `D-06`)** — Policy, runtime provenance, process cleanup, and analyzer crash resilience.
  3. **Batch C (`D-07a`, `D-07b`, `D-08`)** — Witness completeness, reproducer validity, positional-only & class-header coverage.
  4. **Batch D (`D-10`, `D-11`, `D-12`)** — Propagation truncation transparency, token-aware redaction, SARIF URI encoding.

---

## 7. Verification Criteria & Acceptance Conditions

- Every finding **D-01** through **D-12** has at least one failing-before-fix regression test using Freebuff's exact counterexample plus positive controls.
- Targeted `pytest` + `ruff check` clean after each batch, and AST modularity check (`< 300` lines/file, `<= 40` lines/function) clean on all modified/new modules.
- Single full `PYTHONPATH=src .venv/bin/pytest -n 8 -v` pass at the final checkpoint with zero failures and zero unexpected skips, plus protected baselines verified untouched.
