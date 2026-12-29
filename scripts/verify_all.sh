#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
RUFF="${RUFF:-$ROOT_DIR/.venv/bin/ruff}"
PYTEST="${PYTEST:-$ROOT_DIR/.venv/bin/pytest}"

echo "=== [1/5] Ruff Lint (Refactored Modules, Security Tests, R1-R8 Tests, Demo) ==="
"$RUFF" check \
  src/tracelens/path_guards.py \
  src/tracelens/cli.py \
  src/tracelens/cli_commands \
  src/tracelens/server.py \
  src/tracelens/server_routes \
  src/tracelens/investigate.py \
  src/tracelens/investigation \
  src/tracelens/dependencies \
  src/tracelens/semantic/cfg*.py \
  src/tracelens/correlation/graph*.py \
  src/tracelens/correlation/pass_*.py \
  src/tracelens/correlation/contradictions.py \
  src/tracelens/correlation/timeline.py \
  src/tracelens/correlation/registry.py \
  src/tracelens/service.py \
  src/tracelens/runtime/tracer.py \
  src/tracelens/source/graph.py \
  examples/buggy_pr_demo \
  tests/security \
  tests/unit/test_r*.py

echo "=== [2/5] Python Test Suite (pytest -n 8) ==="
PYTHONPATH=src "$PYTEST" -n 8 -q

echo "=== [3/5] Desktop Frontend (Typecheck, Vitest, Build) ==="
(cd desktop && npm run typecheck && npm test && npm run build)

echo "=== [4/5] Desktop Tauri Rust (cargo test) ==="
(cd desktop/src-tauri && cargo test)

echo "=== [5/5] VS Code Extension (Typecheck & Compile) ==="
(cd integrations/vscode && npm run typecheck && npm run compile)

echo "=== ALL CHECKS PASSED ==="
