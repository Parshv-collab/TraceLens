# Contributing to TraceLens

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,semantic,reporting,cst,graph]"
```

## Verification Checks

Run these checks before opening a pull request:

```bash
.venv/bin/ruff check src tests examples benchmarks
.venv/bin/python -m compileall -q src
PYTHONPATH=src .venv/bin/pytest -n 8 -q
```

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
