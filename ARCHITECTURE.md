# TraceLens Architecture & Contributor Guide

TraceLens is an evidence-driven **Program Behaviour Intelligence** platform built around a modular Python analysis engine, an authenticated loopback HTTP API, a Tauri + React desktop application, and a VS Code extension.

## 1. System Overview & Data Flow

```text
  [VS Code Extension] ──CLI `--json`──┐
                                      ▼
  [CLI (`cli.py`)] ──────────► [Service Layer (`service.py`)]
                                      ▲
  [Desktop UI (React)] ──Bearer──► [HTTP Server (`server.py`)]
        ▲                             │
        └─ Tauri Handshake (`lib.rs`) ┴─► [Investigation Pipeline (`investigate.py`)]
                                              │
          ┌───────────┬───────────┬───────────┼───────────┬───────────┐
          ▼           ▼           ▼           ▼           ▼           ▼
       Dept A      Dept B      Dept C      Dept D      Dept E      Dept F
      (Source)   (Semantic)  (Runtime)   (Mutation)  (History) (Correlation)
```

1. **Tauri Sidecar & Handshake (`desktop/src-tauri/`)**: Spawns `tracelens serve --host 127.0.0.1 --port 0 --print-handshake` with the bearer token passed strictly via `TRACELENS_API_TOKEN` (never CLI argv), validates the loopback JSON handshake, and exposes it to React via `get_backend_handshake`.
2. **Authenticated HTTP API (`server.py` + `server_routes/`)**: Validates the bearer token on `/api/v1/*`, dispatches requests through the `@route` registry (including `POST /api/v1/discovery/run`), and delegates to `service.py` (`svc_investigate`, `svc_discover`).
3. **Investigation & Discovery Orchestrator (`investigate.py` + `investigation/`)**: Executes registered stages in deterministic order (`source_and_change` → `runtime_intelligence` → `semantic_and_history` → `mutation_and_synthesis` → `correlation_and_capsule`), producing a redacted, SHA-256-hashed `InvestigationResult`. Legacy `run_investigation()` defaults to `open_ended=False` and `allow_execution=False`; open-ended discovery (`discover_behavioural_bugs` / `tracelens discover`) activates Phases D1–D5 (package-aware `snapshot_stager`, stateful differential oracle, constructor hydration, forward constant/caller exploration, `ExpectationEvidence` mining, `DiscoveryBudget` caps, and `SnapshotArtifactCache`) strictly inside fail-closed `OsSandbox`.

## 2. Modular Package Map

| Layer / Package | Single Responsibility |
| --- | --- |
| `src/tracelens/cli.py` & `cli_commands/` | Argument parsing & Open/Closed subcommand registry (`@register_command`) |
| `src/tracelens/server.py` & `server_routes/` | Loopback HTTP server, auth middleware, & `@route` endpoint handlers |
| `src/tracelens/investigate.py` & `investigation/` | Pluggable A–F investigation pipeline (`@register_stage`) & non-conflation classifier |
| `src/tracelens/source/` | Incremental SHA-256 discovery, Git diff/rename scoping, AST diff, call graph |
| `src/tracelens/semantic/` | Expression grammar, normalization, `@register_stmt_lifter` CFG, Z3 + replay |
| `src/tracelens/runtime/` | Isolated subprocess `sys.settrace`, run comparison, domain mining |
| `src/tracelens/mutation/` & `synthesis/` | Diff-scoped AST mutation, per-test coverage attribution, test synthesis |
| `src/tracelens/history_intel/` | Commit semantic diffing, symbol evolution timelines, semantic `git bisect` |
| `src/tracelens/dependencies/` | Offline manifest extractors (`@register_extractor`), AST import & risk diffing |
| `src/tracelens/correlation/` | Provenance `EvidenceGraph` (`@register_correlation_pass`), contradiction rules, timelines |
| `src/tracelens/intent/` & `capsule/` | Change-intent contracts and tamper-evident `.tlcapsule.json` export/replay |
| `src/tracelens/reporting/` & `drift/` & `flakiness/` | HTML/PDF/SARIF reporters, drift monitoring, flakiness & nondeterminism analysis |
| `src/tracelens/path_guards.py` & `security.py` | Symlink escape checks, Git ref validation, `ExecutionPolicy`, `RedactionPolicy` |
| `desktop/src/api/` & `desktop/src/sections/` | Modular HTTP client (`http.ts` + domain APIs) and React feature sections/hooks |
| `desktop/src-tauri/src/` | Rust sidecar lifecycle (`sidecar.rs`), handshake validation (`models.rs`), Tauri IPC |
| `integrations/vscode/src/` | VS Code `TRACELENS_COMMANDS` registry, CLI runner, diagnostic & tree-view UI |

## 3. Open/Closed Extension Guide

Every major subsystem uses a declarative registry so new features are added in standalone modules without modifying central dispatchers:

- **New CLI subcommand** (`src/tracelens/cli_commands/`):
  ```python
  @register_command("my-cmd", "Short help text", _configure_parser)
  def _cmd_my_cmd(args: argparse.Namespace, target_args: list[str]) -> int: ...
  ```
- **New HTTP endpoint** (`src/tracelens/server_routes/`):
  ```python
  @route("POST", "/api/v1/my-feature")
  def _my_handler(ctx: RouteContext) -> tuple[int, Any]: ...
  ```
- **New Investigation stage** (`src/tracelens/investigation/`):
  ```python
  @register_stage("my_stage", order=45)
  def run_my_stage(ctx: InvestigationContext) -> None: ...
  ```
- **New Dependency ecosystem extractor** (`src/tracelens/dependencies/`):
  ```python
  @register_extractor("pipfile", order=50)
  def extract_pipfile(ctx: ManifestContext) -> None: ...
  ```
- **New Semantic CFG AST statement** (`src/tracelens/semantic/`):
  ```python
  @register_stmt_lifter(ast.Assert)
  def _lift_assert(lifter, st, normals, finished, **kwargs) -> list[BranchState]: ...
  ```
- **New Correlation pass or contradiction rule** (`src/tracelens/correlation/`):
  ```python
  @register_correlation_pass("my_signal", order=90)
  def run_my_signal_pass(ctx: GraphBuildContext) -> None: ...
  ```
- **New VS Code command** (`integrations/vscode/src/commands/index.ts`):
  Append a `CommandSpec` entry (`{ id, label, buildArgs, parse }`) to `TRACELENS_COMMANDS`.

## 4. Security & Correctness Guarantees

- **Untrusted Code Isolation & Honest Policy**: `ExecutionPolicy` defaults to `allow_execution=False` (AST-only static analysis). Target execution (`--run-runtime`, `--run-mutation`, `--run-flakiness`) requires explicit opt-in and runs in isolated subprocesses with resource limits (`ResourceLimits`) — never claimed to be a kernel security sandbox.
- **Path, Symlink & Git Safety**: `path_guards.py` and `security.py` reject NUL/control bytes, path traversal, escaping symlinks, and option-injected Git refs (`--upload-pack=...`). Manifest extractors (`setup.py`) use pure AST inspection (`ast.parse`) and never `eval`/`exec`.
- **Soundness Before Confidence**: Semantic comparisons separate solver-derived candidates from subprocess-verified witnesses (`replay.py`). Exception comparison checks exception types (`TypeError` vs `ZeroDivisionError`), and unproven bounds report `UNKNOWN` or `UNSUPPORTED` rather than fabricating `EQUIVALENT`.
- **Automated Verification Gates**: All subsystems are gated by `pytest` (unit, integration, E2E, Hypothesis differential, and security probes), `ruff check`, TypeScript `tsc --noEmit`, Vitest, and Rust `cargo test`.
