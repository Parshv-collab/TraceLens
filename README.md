# TraceLens: Program Behaviour Intelligence (v2)

Unified, evidence-linked Python behaviour intelligence platform integrating six specialized departments (**A–F**), closed-loop test synthesis, and a central orchestrator (`run_investigation` returning `InvestigationResult`, schema `2.0.0`):

1. **Department A — Source & Change Intelligence** (`tracelens.source`): Incremental SHA-256 + schema-versioned AST discovery cache (`cache.py`), Git diff/rename/deletion scoping (`git_scope.py`), structural AST diff & cross-file move detection (`ast_diff.py`), and cross-file symbol, call, inheritance & impact graph (`graph.py`).
2. **Department B — Precision Semantic Engine** (`tracelens.semantic`): Pure & extended `str`/container expression grammar (`grammar.py`), semantics-preserving normalization (`normalize.py`), CFG lifting with bounded loops, exceptions, and `self.attr` methods (`function_lift.py`, `cfg.py`), dual-backend Z3 + Python-semantics boundary solver (`solver.py`), and isolated subprocess Python replay (`replay.py`).
3. **Department C — Runtime Intelligence** (`tracelens.runtime`): Isolated subprocess `sys.settrace` + `threading.settrace` with v2 telemetry (`duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`), configurable `RedactionPolicy`, `ResourceLimits`, append-only history (`history.py`), run comparison (`compare.py`), and runtime-guided domain mining (`domain_miner.py`).
4. **Department D — Mutation Intelligence & Test Synthesis** (`tracelens.mutation`, `tracelens.synthesis`): Expanded AST mutation operators (`slice_*`, `stmt_swap`, `col_empty`, `branch_true/false`, `break_continue`) with multiline `# pragma: no mutate`, subprocess-isolated per-test coverage attribution (`unittest` & `pytest`), strict `killed`/`crashed`/`timeout`/`survived`/`uncovered`/`unsupported`/`equivalent` classification, and closed-loop witness test synthesis (`test_synth.py`).
5. **Department E — Historical Intelligence** (`tracelens.history_intel`): Diff-verified commit semantic analysis (`commits.py`), multi-commit symbol evolution across renames (`evolution.py`), and `--first-parent` / `full_dag` semantic `git bisect` (`bisect.py`).
6. **Department F — Evidence Correlation & Reporting** (`tracelens.correlation`, `tracelens.reporting`): Bidirectional provenance `EvidenceGraph`, contradiction detection, timeline builder, 7-way `EpistemicStatus` & 4-way `EvidenceKind` tagging, non-conflation classifier, AI refactor verifier (`refactor.py`), and interactive HTML Time-Machine, extractable PDF, SARIF v2.1.0, and JSON exporters.
7. **Central Integration (`tracelens.investigate`)**: `run_investigation()` enforces AST-only inspection by default via `ExecutionPolicy` (`allow_execution=False`, `sandbox_claim="isolation_only_not_security_sandbox"`) and requires explicit opt-in for target runtime tracing, mutation execution, or test synthesis.

## CLI Subcommands (11)

- `tracelens check-expr` — Compare two Python expressions semantically (`--type`, `--bounds`, `--json`)
- `tracelens record` — Record an isolated runtime trace (`--entry`, `--env`, `--timeout`, `--interactive`)
- `tracelens compare` — Compare two recorded runtime runs (`--prev`, `--curr`, `--json`)
- `tracelens history` — List recorded runtime runs
- `tracelens mutate` — Run diff-scoped or full mutation testing (`--semantic`, `--runner`, `--min-score`, `--json`)
- `tracelens synth-tests` — Synthesize and verify tests for surviving mutants (`--framework`, `--out`)
- `tracelens mine-domains` — Mine runtime type and bound assumptions (`--margin`, `--json`)
- `tracelens verify-refactor` — Verify function/method refactors across Git revisions (`--src`, `--json`)
- `tracelens bisect` — Semantic git bisect for a function (`--json`)
- `tracelens history-diff` — Analyze semantic changes between two Git revisions (`--src`, `--json`)
- `tracelens investigate` — Run central A–F investigation (`--base`, `--head`, `--src`, `--tests`, `--entry`, `--run-runtime`, `--run-mutation`, `--synth-tests`, `--max-commits`, `--bisect`, `--read-only`, `--html`, `--pdf`, `--sarif`, `--out-json`, `--json`)

## Quick Verification

```bash
PYTHONPATH=src .venv/bin/pytest -q
```

(Or with system/active environment `pytest` where `dev` dependencies are installed: `PYTHONPATH=src pytest -q`.)

## Documentation

- [Repository Map](REPOSITORY_MAP.md)
- [Documentation Index](docs/README.md)
- [Architecture Assessment](docs/architecture/ARCHITECTURE_ASSESSMENT.md)
- [Architecture & Interfaces](docs/architecture/ARCHITECTURE.md)
- [Department Technical Plans](docs/architecture/DEPARTMENT_TECHNICAL_PLANS.md)
- [Supported Capabilities (v2)](docs/architecture/CAPABILITIES_V2.md)
- [Threat Model & Security Boundaries](docs/security/THREAT_MODEL.md)
- [Desktop Distribution Guide](docs/guides/DESKTOP_DISTRIBUTION.md)
- [Roadmap](docs/architecture/ROADMAP.md)
- [Baseline Provenance](docs/history/BASELINE_PROVENANCE.md)
