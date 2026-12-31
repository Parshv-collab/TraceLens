# TraceLens Stage 4 — Behavioural Exploration, Reproducer Verification & Patch Evaluation

## 1. Guided Input Exploration & Provenance (`semantic/input_explorer.py`)
- Inputs are prioritized by provenance authority (`InputOrigin`):
  1. `explicit_contract`
  2. `runtime_observed`
  3. `type_annotation`
  4. `statistically_inferred` (AST comparison boundary values, cross-type probes such as `None`, and Z3 branch-guard models tagged `cfg_guard_z3:...`)
  5. `unexecutable` (blocked or unsupported callables)
- Type annotations guide candidate generation but are **not** treated as runtime-enforced restrictions; cross-type probes (including `None`) are still generated.
- Bounded exploration (`max_cases`) cannot establish universal equivalence; non-diverging Tier 2 runs return `UNKNOWN` with the executed `InputOrigin`s, `selection_reason`s, and actual executed case count.

## 2. Repeated Differential Experiments & Nondeterminism (`semantic/nondeterminism.py`, `semantic/diff_runner.py`)
- Tier 2 differential execution runs each input `repeat_runs` times (default `3`) inside `OsSandbox`.
- Within-version and between-version outcomes compare return types/values, `stdout`/`stderr`, and full exception type + message (`exc_type` and `exc_msg`, without stripping at `:`).
- Stability classifications: `stable_equal`, `stable_different`, `unstable_old`, `unstable_new`, `both_unstable`, and `inconclusive`.
- Any within-version instability produces `VerdictStatus.UNKNOWN` with nondeterminism diagnostics; `repeat_runs` identical runs provide bounded experimental evidence only, **not** formal proof of determinism.
- Supported callable kinds: top-level functions/coroutines/generators, `@staticmethod`, `@classmethod`, and zero-argument-constructible instance methods. Instance methods requiring constructor arguments, custom `__new__`, or external base classes return `UNSUPPORTED`.

## 3. Independent Reproducer Verification (`synthesis/repro_verifier.py`)
- `ReproVerificationResult` strictly separates four distinct claims:
  - `executed`: whether the reproducer actually ran inside `OsSandbox`.
  - `demonstrated_difference`: whether `old` and `new` snapshots diverged on the witness (does not require an old-pass/new-fail pattern).
  - `demonstrated_contract_violation`: whether an identifiable applicable contract was violated.
  - `verified_regression`: `True` only when `executed`, `demonstrated_difference`, and `demonstrated_contract_violation` all hold.
- Verification states are propagated to JSON, HTML, PDF, and SARIF reports.

## 4. Multi-Check Patch Proposal & Verification (`investigation/patch_proposer.py`)
- `PatchVerificationResult` separates `patch_generated`, `patch_applied`, `patch_executed`, `behavioral_checks_passed`, and `patch_verified`.
- Candidate patches are applied **only** in isolated temporary snapshots; the original target repository is never modified.
- `patch_verified` is `True` only when all applicable checks (`triggering_witnesses`, `unaffected_inputs`, `additional_witnesses`, and `repo_tests` when present) pass inside `OsSandbox`.
- Verified patches are labelled `EXPERIMENTALLY_OBSERVED`, never `PROVEN`.

## 5. Execution Policy & Limitations
- `allow_execution=False` prevents all Tier 2 differential execution, reproducer execution, and patch verification.
- Missing OS-level sandbox (`bwrap`) or static blocking sinks (`EXTERNAL_IO`, `IMPORT_EFFECT`, `DYNAMIC_CODE`) fail closed (`UNSUPPORTED` / `executed=False`) with no host-side fallback.
