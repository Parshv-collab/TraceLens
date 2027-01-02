#!/usr/bin/env bash
# Provision optional comparator environments for Stage 6B/6C.
# Override PYTHON311 to use a specific Python 3.11+ interpreter.
set -euo pipefail

PY="${PYTHON311:-python3.11}"
ROOT="${TRACELENS_STAGE6_TOOL_VENVS:-/tmp}"

if [ ! -x "$ROOT/stage6_appmap_venv/bin/python" ]; then
  "$PY" -m venv "$ROOT/stage6_appmap_venv"
  "$ROOT/stage6_appmap_venv/bin/python" -m pip install --upgrade pip >/dev/null
  "$ROOT/stage6_appmap_venv/bin/python" -m pip install "appmap==4.0.0" "pytest==8.4.2" "pretend==1.0.9"
fi

if [ ! -x "$ROOT/stage6_pynguin_venv/bin/pynguin" ]; then
  "$PY" -m venv "$ROOT/stage6_pynguin_venv"
  "$ROOT/stage6_pynguin_venv/bin/python" -m pip install --upgrade pip >/dev/null
  "$ROOT/stage6_pynguin_venv/bin/python" -m pip install "pynguin==0.48.0"
fi

if [ ! -x "$ROOT/stage6_cmp_venv/bin/crosshair" ]; then
  "$PY" -m venv "$ROOT/stage6_cmp_venv"
  "$ROOT/stage6_cmp_venv/bin/python" -m pip install --upgrade pip >/dev/null
  "$ROOT/stage6_cmp_venv/bin/python" -m pip install "crosshair-tool==0.0.104"
fi

echo "Set TRACELENS_APPMAP_PYTHON=$ROOT/stage6_appmap_venv/bin/python"
echo "Set TRACELENS_PYNGUIN_BIN=$ROOT/stage6_pynguin_venv/bin/pynguin"
echo "CrossHair binary: $ROOT/stage6_cmp_venv/bin/crosshair"
