# 3-Tier Performance & Scalability Results

Measured on `Linux-7.0.0-48-generic-x86_64` (`x86_64`), Python `3.14.4`, raw data in [perf_and_security.json](artifacts/perf_and_security.json).

| Tier | `.py` Files | AST Spans | Discovery (s) | Discovery Peak (KB) | `record` CLI (s) | `investigate --html --sarif` (s) | Semantic + Replay (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Small | 20 | 507 | 0.1993 | 835.3 | 0.6661 | 0.1915 | 0.0379 |
| Medium | 44 | 614 | 0.2729 | 712.8 | 0.6869 | 0.1754 | 0.0328 |
| Large | 94 | 797 | 0.3580 | 718.5 | 0.8119 | 0.2376 | 0.0407 |

Discovery scales sub-linearly with file count (`0.20s` → `0.36s` across 4.7x `.py` files) with `< 1 MB` traced Python allocation peak.
