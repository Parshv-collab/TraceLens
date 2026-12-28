# Master Audit Register (A01–E03)

| ID | Category | Summary | Status | Commit / Evidence |
|---|---|---|---|---|
| **A01** | Semantic | Default parameter changes (`fee=1` -> `fee=50`) | **FIXED & VERIFIED** | `d8c98d4` (`function_lift.py`, `cfg.py`, `test_m1_semantic_hardening.py`) |
| **A02** | Semantic | Removed potentially raising statements (`y = 1 // x`) | **FIXED & VERIFIED** | `d8c98d4` (`function_lift.py`, `cfg.py`, `test_m1_semantic_hardening.py`) |
| **A03** | Semantic | Nested conditional fall-through (`2` -> `None`) | **FIXED & VERIFIED** | `d8c98d4` (`function_lift.py` `_FALLTHROUGH_ID`, `test_m1_semantic_hardening.py`) |
| **A04** | Semantic | Generator conversion (`yield` after `return`) | **FIXED & VERIFIED** | `d8c98d4` (`function_lift.py`, `cfg.py` `Yield`/`YieldFrom`/`Await` -> `UNSUPPORTED`) |
| **A05** | Semantic | Custom decorators (`@double`) | **FIXED & VERIFIED** | `d8c98d4` (`function_lift.py`, `cfg.py` `decorator_list` -> `UNSUPPORTED`) |
| **A06** | Semantic | Root-cause function lifting investigation | **FIXED & VERIFIED** | `d8c98d4` (addressed defaults, raising stmts, fall-through, generators, decorators) |
| **A07** | Mutation | Mutation engine consistency with semantic verdicts | **VERIFIED** | `d8c98d4` (`test_dept_d_mutation.py`, unsupported constructs never filtered as equivalent) |
| **B01** | Proof | `bounded_exhaustive=True` over unexhausted string/container tables | **FIXED & VERIFIED** | `d8c98d4` (`solver.py`, `cfg.py`, `test_dept_b_semantic.py` updated with approval) |
| **C01** | Runtime/Sec | Custom exception `__str__` raising disables tracer / alters target | **FIXED & VERIFIED** | `32d01e5` (`tracer.py` `_safe_exception_message`, `test_m2_runtime_security.py`) |
| **C02** | Runtime/Sec | Secret redaction missing quoted dict keys (`{'password': '...'}`) | **FIXED & VERIFIED** | `32d01e5` + C02 qualname refinement (`security.py`, `test_m2_runtime_security.py`, `test_dept_f_reporting.py`) |
| **C03** | Runtime/Sec | Custom `secret_patterns` dropped in child tracer process | **FIXED & VERIFIED** | `32d01e5` (`tracer.py` `trace_config.json` serialization, `test_m2_runtime_security.py`) |
| **C04** | Runtime/Sec | Timeout/termination trace loss; partial-trace persistence | **FIXED & VERIFIED** | `32d01e5` (`tracer.py` atomic flush, periodic daemon, `SIGTERM` handler, `Popen` escalation) |
| **D01** | CLI/Integ | `verify-refactor` returned exit code `0` on `SILENT_BUG_DETECTED` | **FIXED & VERIFIED** | `2d7bece` (`cli.py` returns `1` on `SILENT_BUG_DETECTED`, `e754dda` parity update) |
| **D02** | CLI/Integ | `investigate` created `.tracelens/` in target repo by default | **FIXED & VERIFIED** | `2d7bece` (`read_only=True` default, `--persist` opt-in, `test_m3_cli_integration.py`) |
| **D03** | CLI/Integ | Stage 1 integration (`capsule/`, `intent/`, `correlation/integrity.py`) | **VERIFIED** | `2d7bece` (`test_m3_cli_integration.py::test_d03_stage1_capsule_intent_and_integrity_end_to_end`) |
| **E01** | Hygiene | Stale `MutaSnap/TraceLens` CLI banner | **FIXED & VERIFIED** | `e754dda` (`cli.py:298`, historical attribution preserved) |
| **E02** | Hygiene | Machine-specific absolute paths in Markdown docs | **FIXED & VERIFIED** | `e754dda` (10 Markdown files updated; JSON provenance hashes untouched) |
| **E03** | Hygiene | 22 MB `docs/validation/artifacts_v2/` retention | **DOCUMENTED & PRESERVED** | `e754dda` (`docs/validation/ARTIFACT_RETENTION_POLICY.md`, all artifacts preserved) |
