#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
RUFF="${RUFF:-$ROOT_DIR/.venv/bin/ruff}"
PYTEST="${PYTEST:-$ROOT_DIR/.venv/bin/pytest}"

TIER="${1:-release}"

echo "=== [Lint & Compile] Ruff + Bytecode Check ==="
"$RUFF" check src tests examples benchmarks
"$PYTHON" -m compileall -q src

if [ "$TIER" = "smoke" ] || [ "$TIER" = "1" ]; then
  echo "=== [Tier 1] Fast Smoke Verification ==="
  PYTHONPATH=src:. "$PYTEST" -m smoke -q
  exit 0
fi

if [ "$TIER" = "regression" ] || [ "$TIER" = "2" ]; then
  echo "=== [Tier 2] Fast Regression Verification (unit + security) ==="
  PYTHONPATH=src:. "$PYTEST" tests/unit/ tests/security/ -n 8 -q
  exit 0
fi

if [ "$TIER" = "integration" ] || [ "$TIER" = "3" ]; then
  echo "=== [Tier 3] Integration & Department Verification ==="
  PYTHONPATH=src:. "$PYTEST" tests/integration/ tests/departments/ -n 8 -q
  exit 0
fi

echo "=== [Tier 4] Complete Python Test Suite (pytest -n 8) ==="
PYTHONPATH=src:. "$PYTEST" -n 8 -q

echo "=== [3/5] Desktop Frontend (Typecheck, Vitest, Build) ==="
(cd desktop && npm run typecheck && npm test && npm run build)

echo "=== [4/5] Desktop Tauri Rust (cargo test) ==="
(cd desktop/src-tauri && cargo test)

echo "=== [5/5] VS Code Extension (Typecheck & Compile) ==="
(cd integrations/vscode && npm run typecheck && npm run compile)

echo "=== ALL CHECKS PASSED ==="
