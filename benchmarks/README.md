# TraceLens Stage 6 Benchmark Harness

This directory contains the Stage 6B/6C external benchmark adapters, dataset definitions, and scoring code. The frozen Stage 6C protocol is in `docs/validation/STAGE6C_FROZEN_PROTOCOL.md`; execute it with `PYTHONPATH=src .venv/bin/python -m benchmarks.stage6c.runner`.

## Reproducible setup

The harness uses no repository-local data outside the pinned commits in `benchmarks/stage6b/dataset.py` and `benchmarks/stage6c/dataset.py`. Cache and tool paths are configurable:

| Variable | Purpose | Default |
|---|---|---|
| `TRACELENS_STAGE6B_CACHE_ROOT` | Stage 6B clone cache | `/tmp/stage6b_oss` |
| `TRACELENS_STAGE6C_CACHE_ROOT` | Stage 6C clone cache | `/tmp/stage6c_oss` |
| `TRACELENS_APPMAP_PYTHON` | AppMap Python interpreter | `/tmp/stage6_appmap_venv/bin/python` or `appmap-python` on `PATH` |
| `TRACELENS_PYNGUIN_BIN` | Pynguin executable | `/tmp/stage6_pynguin_venv/bin/pynguin` or `pynguin` on `PATH` |

Existing OSS caches are accepted only when their `origin` URL matches the dataset spec and the pinned commit resolves. Synthetic Stage 6C diff repositories carry a manifest marker and are rebuilt when the marker or commits do not match.

Provision optional comparator environments with:

```bash
bash benchmarks/setup_stage6_tools.sh
```

This provisions AppMap (`/tmp/stage6_appmap_venv`), Pynguin (`/tmp/stage6_pynguin_venv`) and CrossHair (`/tmp/stage6_cmp_venv`, `crosshair-tool==0.0.104`).

Pynguin 0.48 requires Python 3.11. If it is not installed, its records are marked `not_evaluated` and are excluded from scoring; they are never reported as a 0-score.

## Scoring rules

- Runs with status `error`, `timeout`, `unsupported`, or `not_evaluated` are excluded from the confusion matrix and evidence averages.
- `UNKNOWN`/`UNSUPPORTED` TraceLens verdicts receive only the `explanation` evidence field.
- Historical evidence counts only for a validated non-equivalent fix with executed pre/post observations.
- `reproducer_valid` is true only after an executed reproducer demonstrates the difference.
- AppMap runs parent and fix snapshots differentially; pytest collection/import errors are errors, not regressions.
- Relative comparisons are reported only on the shared evaluated-case subset.
