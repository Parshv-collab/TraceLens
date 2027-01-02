# Contributing to TraceLens

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,semantic,reporting,cst,graph]"
```

## Verification Tiers

No tests are silently excluded when running plain `pytest`; explicit tiers speed up feedback:

- **Tier 1 — Fast smoke verification** (imports, CLI `--help`, AST-only investigation, reporting, core security):
  ```bash
  .venv/bin/ruff check src tests benchmarks && PYTHONPATH=src:. .venv/bin/pytest -m smoke -q
  ```
- **Tier 2 — Fast regression verification** (all unit + security tests):
  ```bash
  .venv/bin/ruff check src tests benchmarks && PYTHONPATH=src:. .venv/bin/pytest tests/unit/ tests/security/ -n 8 -q
  ```
- **Tier 3 — Integration verification** (cross-module integration + all 6 department suites):
  ```bash
  PYTHONPATH=src:. .venv/bin/pytest tests/integration/ tests/departments/ -n 8 -q
  ```
- **Tier 4 — Full release verification** (all Python tests including mutation/E2E/benchmarks + lint):
  ```bash
  .venv/bin/ruff check src tests examples benchmarks
  .venv/bin/python -m compileall -q src
  PYTHONPATH=src:. .venv/bin/pytest -n 8 -q
  ```

You can also run tiers via `./scripts/verify_all.sh [smoke|regression|integration|release]`.

## Architecture & Style Rules

- Keep business logic, API/state, and UI/CLI layers separate (see [ARCHITECTURE.md](ARCHITECTURE.md)).
- Keep functions under 40 lines and files under 300 lines where practical.
- Never execute target repository code without explicit execution-policy opt-in (`allow_execution=True`) and `OsSandbox` isolation.
- Never weaken conservative `UNKNOWN` / `UNSUPPORTED` verdicts or upgrade experimental sampling into `PROVEN`.

## Adding a New CLI Command

1. Add a handler function and `@register_command("my-cmd", "Description", _cfg_my_cmd)` in `src/tracelens/cli_commands/`.
2. Import the module in `src/tracelens/cli_commands/__init__.py` if adding a new file.
3. Add unit and CLI/API parity tests in `tests/unit/` and `tests/e2e/test_cli_gui_parity.py`.
4. Document the subcommand in `README.md`.
