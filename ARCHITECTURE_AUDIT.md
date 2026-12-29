# TraceLens Codebase Architecture Audit

**Baseline Commit**: `a51500f76f8ab0661eb15abc633325155261bb9c` (`main`)
**Scope**: Read-only structural audit of ~34,393 lines of source code (`28,295` Python + `6,098` TypeScript/React/Rust).

---

## 1. Tech Stack, Entry Points & Tooling

- **Python Engine (`src/tracelens/`, 28,295 LOC)**:
  - Python 3.10+ (tested on 3.14.4), optional `z3-solver`, `fpdf2`, `libcst`, `networkx`.
  - Entry points: `src/tracelens/__main__.py`, `src/tracelens/cli.py` (`tracelens` console script, 19 subcommands including the core 11), `src/tracelens/service.py`, `src/tracelens/server.py` (loopback HTTP API), `src/tracelens/investigate.py` (`run_investigation`).
- **Desktop App (`desktop/`, ~5,415 TS/RS LOC)**:
  - React 18 + TypeScript + Vite (`desktop/src/main.tsx`, `App.tsx`, `api/client.ts`, 13 section views).
  - Tauri v2 Rust host (`desktop/src-tauri/src/main.rs`, `lib.rs`) spawning the PyInstaller sidecar (`tracelens-engine`).
- **IDE & CI Integrations (`integrations/`, `.github/workflows/`)**:
  - VS Code extension (`integrations/vscode/src/extension.ts`, 523 LOC), PyCharm external tools, GitLab CI, GitHub Actions (`tracelens.yml`, `release-desktop.yml`).
- **Existing Test & Linter Setup**:
  - Python: `pytest 9.2.0`, `pytest-xdist 3.9.0`, `hypothesis 6.179.0` (286 tests across `tests/{unit,departments,security,integration,e2e}/`).
  - Desktop/VS Code/Rust: `vitest`, `tsc --noEmit`, `cargo test`.
  - **Gap**: No `ruff` or `mypy` configuration/enforcement is currently installed or wired in `pyproject.toml`.

---

## 2. God Files (>400 Lines), Tight Coupling & Edge Cases

### Python God Files (23 files > 400 LOC)
| Lines | File | Key Structural / Coupling Issues |
|---:|---|---|
| 2,001 | `src/tracelens/correlation/graph.py` | 58 `if/elif ==` branches; mixes schema redaction, ID hashing, epistemic tagging, contradiction detection, timeline building, and graph construction. |
| 1,797 | `src/tracelens/semantic/cfg.py` | `_CfgLifter` (~640 lines), AST extraction, constant folding, Z3 CFG solving, and Python eval fallback in one file. |
| 1,681 | `src/tracelens/dependencies/analyzer.py` | Mixes Git queries, PEP 508 / `pyproject.toml` / `setup.cfg` / `setup.py` manifest parsing, local env inspection, and AST deprecated-API scanning. |
| 1,393 | `src/tracelens/investigate.py` | `run_investigation()` (~750 lines) orchestrates all 6 departments + Stage 1/2 features inline with duplicated Git/path helpers. |
| 1,224 | `src/tracelens/server.py` | `TraceLensRequestHandler` (~910 lines, 53 `if/elif ==` route branches) mixes HTTP transport, path validation, terminal command parsing, and service dispatch. |
| 1,168 | `src/tracelens/flakiness/analyzer.py` | Mixes inline `_UNITTEST_RUNNER_CODE` script, AST nondeterminism visitor, JUnit XML parsing, and multi-run execution. |
| 1,036 | `src/tracelens/contracts.py` | Single file holding all versioned dataclasses, enums, and serialization helpers across all 6 departments. |
| 943 | `src/tracelens/impact/scorer.py` | Combines graph traversal, historical co-change mining, test mapping, and scoring weights. |
| 938 | `src/tracelens/source/graph.py` | Symbol extraction, import resolution, call graph, and inheritance graph combined. |
| 858 | `src/tracelens/runtime/tracer.py` | Parent process launcher + child `sys.settrace` callback + periodic signal flusher in one file. |
| 781 | `src/tracelens/service.py` | Service facade covering all 18+ CLI/GUI operations in one module. |
| 761 | `src/tracelens/synthesis/test_synth.py` | Witness extraction, AST/class-method test generation, and subprocess test verification. |
| 761 | `src/tracelens/drift/monitor.py` | Baseline persistence, statistical drift comparison, and distribution checks. |
| 743 | `src/tracelens/storage.py` | SQLite schema migrations, project/investigation/activity/report/drift CRUD. |
| 695 | `src/tracelens/mutation/operators.py` | Large operator `if/elif` chains instead of an Open/Closed operator registry. |
| 682 | `src/tracelens/history_intel/commits.py` | Git commit walking, diff extraction, and semantic comparison. |
| 648 | `src/tracelens/semantic/solver.py` | Z3 encoding + finite-domain sampling + boundary solver combined. |
| 635 | `src/tracelens/correlation/correlator.py` | Report assembly, finding correlation, and integrity verification. |
| 634 | `src/tracelens/cli.py` | Single ~600-line `main()` with 23 `if args.cmd ==` branches instead of a subcommand handler registry. |
| 609 | `src/tracelens/reporting/html_report.py` | Large inline HTML/CSS/JS template strings mixed with data preparation. |
| 608 | `src/tracelens/source/ast_diff.py` | Structural AST diffing and cross-file move detection. |
| 538 | `src/tracelens/history_intel/evolution.py` | Multi-commit symbol tracking across renames. |
| 443 | `src/tracelens/mutation/runner.py` | Parallel worker pool + pytest/unittest subprocess runner. |

### TypeScript & Rust Files > 400 LOC
| Lines | File | Key Issues |
|---:|---|---|
| 654 | `desktop/src/api/client.ts` | All types, handshake/auth storage, `request()`, and 25+ endpoint methods in one file. |
| 578 | `desktop/src-tauri/src/lib.rs` | Backend config, sidecar resolution, process lifecycle, Tauri commands, and unit tests together. |
| 523 | `integrations/vscode/src/extension.ts` | Extension activation, diagnostics, commands, and CLI runner in one file. |
| 403 | `desktop/src/sections/InvestigationsSection.tsx` | Form state, polling/loading, evidence graph rendering, and exports in one component. |

### Observed Duplication & Edge-Case Risks
- **Duplicated security/Git utilities**: `_check_parts_no_escaping_symlinks` is duplicated across `investigate.py`, `intent/loader.py`, and `capsule/capsule.py`; `_is_git_repo` is duplicated in `investigate.py` and `dependencies/analyzer.py`.
- **Open/Closed bottlenecks**: Adding a CLI command requires editing `cli.py`, `service.py`, `server.py`, and `desktop/src/api/client.ts` in lockstep.
- **Unenforced static checks**: `ruff` and `mypy` are not yet configured in `pyproject.toml`.

---

## 3. Proposed Modular Target Structure

Keep top-level `src/tracelens/` package names intact for backward compatibility while splitting oversized modules into cohesive sub-modules (`<=300` LOC each) behind clean `__init__.py` re-exports:

- `cli/` (`registry.py`, `parsers.py`, `commands/*.py`) replacing monolithic `cli.py:main()`
- `server/` (`app.py`, `router.py`, `security_headers.py`, `routes/*.py`) replacing monolithic `server.py`
- `investigate/` (`pipeline.py`, `context.py`, `steps/*.py`) replacing 750-line `run_investigation()`
- `correlation/` (`graph_builder.py`, `contradictions.py`, `timeline.py`, `epistemic.py`, `correlator.py`, `integrity.py`, `refactor.py`)
- `semantic/` (`cfg_lifter.py`, `cfg_z3.py`, `cfg_eval.py`, `solver_z3.py`, `solver_finite.py`, ...)
- `mutation/` (`registry.py`, `operators/*.py`, `runner.py`, `coverage.py`)
- `dependencies/` (`manifests/*.py`, `env_inspector.py`, `ast_scanner.py`, `analyzer.py`)
- `desktop/src/api/` (`types.ts`, `transport.ts`, `endpoints/*.ts`)

---

## 4. Prioritized Step-by-Step Refactoring Roadmap

Each milestone locks down behavior with tests first, refactors one module/subsystem cleanly under `<300` LOC/file and `<40` LOC/function, and runs full verification:

1. **Milestone R1 — Shared Security & Git Utilities + Linter Baseline**:
   Consolidate duplicated `_check_parts_no_escaping_symlinks` and `_is_git_repo` into `security.py` / `source/git_scope.py`; configure `ruff` in `pyproject.toml`.
2. **Milestone R2 — CLI Subcommand Registry (`cli.py`, 634 LOC)**:
   Replace the 23-branch `if args.cmd ==` monolith with a command registry (`cli/commands/`), keeping `tracelens.cli:main` 100% compatible.
3. **Milestone R3 — HTTP Router & Route Handlers (`server.py`, 1,224 LOC)**:
   Extract route table + per-domain handlers (`server/routes/`) and terminal validation out of `TraceLensRequestHandler`.
4. **Milestone R4 — Investigation Pipeline (`investigate.py`, 1,393 LOC)**:
   Decompose `run_investigation()` into composable pipeline stages (`investigate/steps/`).
5. **Milestone R5 — Correlation & Evidence Graph (`correlation/graph.py`, 2,001 LOC)**:
   Split `contradictions.py`, `timeline.py`, `epistemic.py`, and `graph_builder.py`.
6. **Milestone R6 — Semantic CFG & Solver (`semantic/cfg.py` 1,797 LOC, `solver.py` 648 LOC)**:
   Separate CFG lifting, Z3 solving, and Python fallback evaluation.
7. **Milestone R7 — Mutation Operator Registry & Flakiness/Dependency Analyzers**:
   Convert `mutation/operators.py` to an Open/Closed operator registry; split `dependencies/analyzer.py` (1,681 LOC) and `flakiness/analyzer.py` (1,168 LOC).
8. **Milestone R8 — Desktop Client & Rust Host (`client.ts` 654 LOC, `lib.rs` 578 LOC, `extension.ts` 523 LOC)**:
   Split `desktop/src/api/` by domain, modularize `lib.rs`, and split `InvestigationsSection.tsx` (403 LOC).
