# TraceLens Repository Map

Quick navigation guide for contributors and maintainers.

## Top-Level Layout

| Path | Responsibility |
|---|---|
| `src/tracelens/` | Python analysis engine, CLI, HTTP API server, and frozen sidecar entrypoint |
| `tests/` | Organised test suite (`unit/`, `departments/`, `security/`, `integration/`, `e2e/`) |
| `desktop/` | TraceLens Desktop React/Vite frontend (`src/`) and Tauri v2 Rust host (`src-tauri/`) |
| `integrations/` | VS Code extension (`vscode/`), PyCharm external tools (`pycharm/`), GitLab CI template (`gitlab/`) |
| `scripts/packaging/` | Cross-platform sidecar builder (`build_sidecar.py`) and icon generator (`generate_icons.py`) |
| `packaging/` | PyInstaller packaging workspace (`pyinstaller/`) |
| `benchmarks/` | Versioned 3-cohort benchmark runner (`run_benchmark.py`) |
| `docs/` | Structured documentation (`architecture/`, `guides/`, `security/`, `audit/`, `validation/`, `history/`) |
| `.github/workflows/` | PR analysis workflow (`tracelens.yml`) and cross-platform desktop release workflow (`release-desktop.yml`) |

## Six Intelligence Departments (`src/tracelens/`)

| Department | Package | Key Modules |
|---|---|---|
| **A — Source & Change Intelligence** | `src/tracelens/source/` | `discovery.py`, `cache.py`, `git_scope.py`, `ast_diff.py`, `graph.py` |
| **B — Precision Semantic Engine** | `src/tracelens/semantic/` | `grammar.py`, `normalize.py`, `function_lift.py`, `cfg.py`, `solver.py`, `replay.py`, `engine.py` |
| **C — Runtime Intelligence** | `src/tracelens/runtime/` | `tracer.py`, `history.py`, `compare.py`, `domain_miner.py` |
| **D — Mutation Intelligence & Synthesis** | `src/tracelens/mutation/`, `src/tracelens/synthesis/` | `operators.py`, `coverage.py`, `runner.py`, `test_synth.py` |
| **E — Historical Intelligence** | `src/tracelens/history_intel/` | `commits.py`, `evolution.py`, `bisect.py` |
| **F — Evidence Correlation & Reporting** | `src/tracelens/correlation/`, `src/tracelens/reporting/` | `graph.py`, `correlator.py`, `integrity.py`, `refactor.py`, `html_report.py`, `pdf_report.py`, `sarif.py` |

## Cross-Cutting Platform Subsystems (`src/tracelens/`)

- **CLI & Service Layer**: `cli.py`, `service.py`, `investigate.py`, `__main__.py`, `_frozen.py`
- **Desktop Loopback Server & Storage**: `server.py`, `storage.py`, `monitor.py`
- **Next-Gen Differentiators**: `capsule/capsule.py`, `intent/` (`loader.py`, `evaluator.py`), `impact/scorer.py`, `drift/monitor.py`, `flakiness/analyzer.py`, `dependencies/analyzer.py`, `integrations/` (`github.py`, `gitlab.py`, `pr_analyzer.py`)
- **Contracts & Security**: `contracts.py`, `security.py`, `logging_config.py`

## CLI Subcommands (`tracelens <cmd>`)

Defined in `src/tracelens/cli.py` and backed by `src/tracelens/service.py`:
- Core 11: `check-expr`, `record`, `compare`, `history`, `mutate`, `synth-tests`, `mine-domains`, `verify-refactor`, `bisect`, `history-diff`, `investigate`
- Extended: `export-capsule`, `replay-capsule`, `impact`, `drift`, `flakiness`, `deps`, `pr-analyze`, `serve`

## Test Organisation (`tests/`)

| Directory | Contents |
|---|---|
| `tests/unit/` | Fast unit tests for contracts, semantics, Z3/PDF, C1–C5 features, desktop backend, coverage expansion |
| `tests/departments/` | Department A–F focused test suites (`test_dept_a_source.py` .. `test_dept_f_reporting.py`) |
| `tests/security/` | Security, redaction, differential testing, challenger probes, M1/M2 hardening tests |
| `tests/integration/` | Cross-module integration, Stage 1/2 wiring, M3 CLI integration |
| `tests/e2e/` | Full-stack E2E (`test_end_to_end_v2.py`), 18-op CLI/GUI parity (`test_cli_gui_parity.py`), benchmark (`test_benchmark.py`) |

## Main Developer Commands

```bash
# Run Python tests
.venv/bin/pytest -q

# Run Desktop frontend tests & build
cd desktop && npm test -- --run && npm run build

# Run Rust Tauri host tests
cd desktop/src-tauri && cargo test

# Build standalone PyInstaller engine sidecar
.venv/bin/python scripts/packaging/build_sidecar.py
```
