# TraceLens Architecture & Engineering Rules (`GEMINI.md`)

All future development and refactoring in this repository must follow these permanent rules:

## 1. Separation of Concerns
- Keep **business/domain logic**, **data/API/persistence state**, and **UI/CLI presentation layers** in strictly separate modules.
- CLI (`cli.py`) and HTTP (`server.py`) handlers must only parse/validate inputs, call service-layer functions, and format responses — never embed domain algorithms or raw Git/AST logic.
- Desktop UI components (`desktop/src/sections/`) must consume typed API client hooks/modules and remain decoupled from transport/handshake details.

## 2. Extensible Design (Open/Closed Principle)
- Replace giant `if/elif` or `switch` dispatch chains with **registries, protocols/interfaces, or strategy mappings** so new commands, routes, mutation operators, report exporters, and analyzers are added via new files rather than editing central monoliths.
- Extract duplicated cross-module helpers (e.g., Git checks, symlink/path validation) into shared infrastructure modules (`security.py`, `source/git_scope.py`) instead of re-implementing them per feature.

## 3. Size & Modularity Limits
- **Functions**: Keep functions under **40 lines** with shallow nesting and early returns.
- **Files**: Keep source files under **300 lines**. One file = one clear responsibility.
- Split large classes/lifters (e.g., `_CfgLifter`, `TraceLensRequestHandler`, `EvidenceGraph` builders) into focused, composable units.

## 4. Zero-Regression Guarantee
- **Never** refactor a module until automated tests exist covering its current observable behavior.
- **Always** run all available tests, typecheckers, and linters after every change:
  - Python: `.venv/bin/pytest -n 8 -q` (and targeted module tests during iteration)
  - Desktop: `cd desktop && npm test -- --run && npm run typecheck && npm run build`
  - Rust: `cd desktop/src-tauri && cargo test`
  - VS Code extension: `cd integrations/vscode && npm run typecheck`
- Preserve all 6 intelligence departments, all 11+ CLI commands, existing public APIs/schemas, and protected baseline repositories.
