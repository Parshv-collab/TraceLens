# TraceLens: Program Behaviour Intelligence (v2)

[![CI](https://github.com/Parshv-collab/TraceLens/actions/workflows/ci.yml/badge.svg)](https://github.com/Parshv-collab/TraceLens/actions/workflows/ci.yml)

**Not just detecting that code changed — explaining what changed, proving how behaviour diverged, localizing when it entered history, and synthesizing verified regression tests.**

TraceLens is an evidence-linked Python behaviour intelligence platform integrating six specialized departments (**A–F**), closed-loop test synthesis, an authenticated desktop application (Tauri + React), and a VS Code extension. See [ARCHITECTURE.md](ARCHITECTURE.md) for the modular design and Open/Closed extension guide.

## Key Capabilities

1. **Department A — Source & Change Intelligence** (`tracelens.source`): Incremental SHA-256 + schema-versioned AST discovery cache, Git diff/rename/deletion scoping, structural AST diff & cross-file move detection, and cross-file symbol, call, inheritance & predictive impact graph.
2. **Department B — Precision Semantic Engine** (`tracelens.semantic`): Pure & extended `str`/container expression grammar, semantics-preserving normalization, CFG lifting with bounded loops, exceptions, and `self.attr` methods, dual-backend Z3 + Python-semantics boundary solver, and isolated subprocess Python replay.
3. **Department C — Runtime Intelligence** (`tracelens.runtime`): Isolated subprocess `sys.settrace` + `threading.settrace` with v2 telemetry (`duration_ms`, `peak_memory_kb`, `threads_observed`, `missing_event_reasons`, `state_transitions`, `type_observations`), configurable `RedactionPolicy`, `ResourceLimits`, append-only history, run comparison, behavioural drift monitoring, and runtime-guided domain mining.
4. **Department D — Mutation Intelligence & Test Synthesis** (`tracelens.mutation`, `tracelens.synthesis`): Expanded AST mutation operators (`slice_*`, `stmt_swap`, `col_empty`, `branch_true/false`, `break_continue`) with multiline `# pragma: no mutate`, subprocess-isolated per-test coverage attribution (`unittest` & `pytest`), strict `killed`/`crashed`/`timeout`/`survived`/`uncovered`/`unsupported`/`equivalent` classification, flakiness analysis, and closed-loop witness test synthesis.
5. **Department E — Historical Intelligence** (`tracelens.history_intel`): Diff-verified commit semantic analysis, multi-commit symbol evolution across renames, and `--first-parent` / `full_dag` semantic `git bisect`.
6. **Department F — Evidence Correlation & Reporting** (`tracelens.correlation`, `tracelens.reporting`): Bidirectional provenance `EvidenceGraph`, contradiction detection, timeline builder, 7-way `EpistemicStatus` & 4-way `EvidenceKind` tagging, non-conflation classifier, AI refactor verifier, and interactive HTML Time-Machine, extractable PDF, SARIF v2.1.0, and tamper-evident `.tlcapsule.json` exporters.
7. **Central Integration & Open-Ended Discovery (`tracelens.investigate`)**: Legacy `run_investigation()` enforces AST-only inspection by default via `ExecutionPolicy` (`allow_execution=False`, `open_ended=False`). The unified `discover_behavioural_bugs()` API and `tracelens discover` workflow activate package-aware snapshot staging (D1), stateful mutation/sequence observation (D2), constructor hydration and constant/decorator propagation (D3), `ExpectationEvidence` contract mining and patch verification (D4), and deterministic `DiscoveryBudget` + `SnapshotArtifactCache` controls (D5) strictly inside fail-closed `OsSandbox`.

## Benchmark Results & Real-World OSS Validation

All numbers below come from executable runs in [BENCHMARK_V3.md](docs/validation/BENCHMARK_V3.md), [EXTERNAL_VALIDATION_V2.md](docs/validation/EXTERNAL_VALIDATION_V2.md), and read-only OSS repository investigations. Stage 6C results are preliminary and corrected in [STAGE6C_GOAL_COMPLETION_REPORT.md](docs/validation/STAGE6C_GOAL_COMPLETION_REPORT.md); do not treat earlier "50% superiority" claims as independent benchmark conclusions.

### Open-Ended Discovery Evaluation (`benchmarks/discovery_eval/`)

Evaluated on `27` independent historical commits across `8` unfamiliar OSS repositories (`marshmallow`, `jmespath`, `cachetools`, `tenacity`, `defusedxml`, `attrs`, `furl`, `humanize`) with zero Stage 6–6D overlap (`27/27` ground truth verified independently in Python). Full methodology, sealed Held-Out hashes, and per-case outcomes are recorded in [DISCOVERY_EVALUATION_RESULTS.md](docs/discovery/DISCOVERY_EVALUATION_RESULTS.md) and [DISCOVERY_IMPLEMENTATION_REPORT.md](docs/discovery/DISCOVERY_IMPLEMENTATION_REPORT.md).

- **Actionable Bug-Discovery Recall (`16` positives):** Open-Ended `4/16` (`25.0%`; `dev` `3/5`, `val` `0/4`, `held_out` `1/7`) vs Legacy `0/16` (`0.0%`). Zero-test discovery (`DC-2`), constant-edit caller propagation (`DC-3`), and hydrated stateful `__init__` divergence (`DC-4`) succeed without existing tests.
- **False Positives & Epistemic Soundness:** `0` false `confirmed_regression`, `0` false actionable diffs across all `8` non-regressions (`2` verified `equivalent_refactor`, `6` honest `UNKNOWN`/`UNSUPPORTED`), `3/3` correct `DC-8` abstentions, and `0` epistemic violations (`strict_precision = 1.0`).
- **Reproducer Validity:** `4/4` (`100.0%`) executed in fresh isolated sandboxes and demonstrated `old != new`. Remaining `12/16` missed positives abstained cleanly as `UNKNOWN`/`UNSUPPORTED` due to unhydrated external/framework types or intentional static `importlib` blocking (`DC-6`).

### Controlled Ground Truth (`BENCHMARK_V3.md`)
- **Classification Accuracy (19 ground-truth cases + `OrderFlow` 10-commit lab)**: `TP=12`, `FP=0`, `FN=0`, `TN=7` (**Precision = `1.00`**, **Recall = `1.00`**)
- **Witness Replay Rate**: `11/11` (**100.0%**) · **Synthesized Test Validity**: `3/3` (**100.0%**) · **Semantic Bisect Accuracy**: `2/2` (**100.0%**, `0.306s`)
- **Cross-Boundary Reproducers & Interactive UI**: Every verified `DIFFERENT` verdict emits a linked `repro_<id>` (`repro_script` + unified-diff `patch_suggestion` + impacted callers + dependency changes) visualized in the Desktop Interactive Evidence Graph (`EvidenceGraphCard`).

### Large & Famous Open-Source Repositories (Read-Only, `0` False Positives)

| Repository | Revision / Range | Evidence Graph (Nodes / Edges) | Latency | Outcome |
|---|---|---:|---:|---|
| `fastapi/fastapi` | `HEAD~2..HEAD` (`3c09ba2`) | `9,958` / `9,518` | `20.79s` | `0` FPs (`1` honest `UNSUPPORTED` str constant) |
| `fastapi/fastapi` (`#17054` 205 fix) | `3014d4e~1..3014d4e` | `9,960` / `8,748` | `31.55s` | `0` FPs (`1` honest `UNSUPPORTED` async/yield) |
| `psf/requests` | `HEAD~2..HEAD` | `888` / `869` | `2.12s` | `0` FPs |
| `pallets/click` | `398f915..433aba8` | `1,903` / `4,260` | `17.94s` | **`4` proven `EQUIVALENT_REFACTOR`**, `0` FPs |
| `pytest-dev/pluggy` | `2edab5e..0484f3b` | `574` / `891` | `4.16s` | `0` FPs (`14` honest `UNSUPPORTED`) |
| `bottlepy/bottle` | `HEAD~5..HEAD` | `1,052` / `1,399` | `58.12s` | `0` FPs (`8` honest `UNSUPPORTED`) |
| `pallets/markupsafe` | `HEAD~5..HEAD` | `154` / `218` | `2.86s` | `0` FPs (`1` honest `UNSUPPORTED`) |
| `pallets/itsdangerous` | `060bb1c..672971d` | `193` / `196` | `3.02s` | `0` FPs (`2` honest `UNSUPPORTED`) |

## Quickstart

```bash
# Create virtual environment and install TraceLens with all optional extras
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,semantic,reporting]"

# 0. Run the self-contained buggy-PR demo (catches a silent boundary bug that passes pytest)
# Note: runtime/mutation subprocesses use resource limits and isolation, not a full security sandbox.
# Tier-2 arbitrary target execution requires OsSandbox (bwrap fail-closed).
make demo

# 1. Run a read-only A–F investigation with JSON + HTML + SARIF output
PYTHONPATH=src .venv/bin/python -m tracelens investigate /path/to/repo --base HEAD~1 --head HEAD --read-only --html report.html --sarif report.sarif --json

# 2. Launch the local authenticated API server + Desktop UI
PYTHONPATH=src .venv/bin/python -m tracelens serve --host 127.0.0.1 --port 8765
cd desktop && npm run dev
```

## Verification Commands & Test Tiers

See [TEST_EXECUTION_PERFORMANCE_REPORT.md](docs/validation/TEST_EXECUTION_PERFORMANCE_REPORT.md) for measured timings and before/after benchmarks across all 4 tiers.

```bash
# Fast smoke verification (Tier 1: lint + imports, CLI, AST-only investigation, reports, security)
.venv/bin/ruff check src tests benchmarks && PYTHONPATH=src:. .venv/bin/pytest -m smoke -q

# Fast regression verification (Tier 2: all unit + security suites)
PYTHONPATH=src:. .venv/bin/pytest tests/unit/ tests/security/ -n 8 -q

# Integration verification (Tier 3: all integration + 6 department suites)
PYTHONPATH=src:. .venv/bin/pytest tests/integration/ tests/departments/ -n 8 -q

# Complete Python release verification (Tier 4: all unit/security/integration/dept/mutation/E2E/benchmark tests)
PYTHONPATH=src:. .venv/bin/pytest -n 8 -q

# Full cross-language release verification (Ruff + Pytest + Desktop Vitest/Build + Rust cargo test + VS Code)
./scripts/verify_all.sh

# Desktop frontend typecheck, Vitest (4 passed), & production build
cd desktop && npm run typecheck && npm test && npm run build

# Desktop Tauri Rust unit tests (8 passed)
cd desktop/src-tauri && cargo test

# VS Code extension typecheck & compile (0 errors)
cd integrations/vscode && npm run typecheck && npm run compile
```

## CLI Subcommands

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
- `tracelens investigate` — Run central A–F investigation (`--base`, `--head`, `--src`, `--tests`, `--entry`, `--run-runtime`, `--run-mutation`, `--synth-tests`, `--max-commits`, `--bisect`, `--read-only`, `--open-ended`, `--verify-patches`, `--sandboxed-propagation`, `--budget-max-callables`, `--budget-max-inputs`, `--budget-timeout`, `--html`, `--pdf`, `--sarif`, `--out-json`, `--json`)
- `tracelens discover` — Run open-ended whole-repo behavioural discovery (`--base`, `--head`, `--src`, `--tests`, `--static-only`, `--no-verify-patches`, `--validate-history`, `--budget-max-callables`, `--budget-max-inputs`, `--budget-timeout`, `--persist`, `--html`, `--pdf`, `--sarif`, `--out-json`, `--json`)
- `tracelens impact` — Compute cross-file symbol, call, and predictive change impact (`--base`, `--head`, `--src`, `--json`)
- `tracelens drift` — Detect behavioural drift against a saved runtime baseline (`--baseline`, `--json`)
- `tracelens flakiness` — Scan for AST nondeterminism hazards statically by default (`--execute` to run target tests, `--runs`, `--runner`, `--json`)
- `tracelens deps` — Analyze dependency manifests, usage, diffs, and deprecated APIs (`--base`, `--head`, `--src`, `--json`)
- `tracelens pr-analyze` — Analyze a PR diff across base and head revisions (`--base`, `--head`, `--json`)
- `tracelens serve` — Launch the local authenticated HTTP API server (`--host`, `--port`)
- `tracelens export-capsule` — Export a tamper-evident `.tlcapsule.json` investigation capsule (`--out`)
- `tracelens replay-capsule` — Replay and verify an exported `.tlcapsule.json` capsule (`--json`)

## Documentation

- [Contributing Guide](CONTRIBUTING.md)

- [Architecture & Contributor Guide](ARCHITECTURE.md)
- [Repository Map](REPOSITORY_MAP.md)
- [Documentation Index](docs/README.md)
- [Architecture Assessment](docs/architecture/ARCHITECTURE_ASSESSMENT.md)
- [Architecture & Interfaces](docs/architecture/ARCHITECTURE.md)
- [Department Technical Plans](docs/architecture/DEPARTMENT_TECHNICAL_PLANS.md)
- [Supported Capabilities (v2)](docs/architecture/CAPABILITIES_V2.md)
- [Threat Model & Security Boundaries](docs/security/THREAT_MODEL.md)
- [Desktop Distribution Guide](docs/guides/DESKTOP_DISTRIBUTION.md)
- [Roadmap](docs/architecture/ROADMAP.md)
- [Open-Ended Discovery Implementation Report](docs/discovery/DISCOVERY_IMPLEMENTATION_REPORT.md)
- [Open-Ended Discovery Evaluation Results](docs/discovery/DISCOVERY_EVALUATION_RESULTS.md)
- [Open-Ended Discovery Evaluation Protocol](docs/discovery/DISCOVERY_EVALUATION_PROTOCOL.md)
- [Baseline Provenance](docs/history/BASELINE_PROVENANCE.md)
