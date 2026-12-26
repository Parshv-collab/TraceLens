# Performance & Scalability Results (TraceLens v2)

All measurements in this report are grounded strictly in the recorded v2 benchmark artifacts [scale_benchmarks_v2.json](artifacts_v2/scale_benchmarks_v2.json) and [external_validation_v2.json](artifacts_v2/external_validation_v2.json), measured on `Linux-7.0.0-48-generic-x86_64-with-glibc2.43` (`x86_64`), Python `3.14.4`.

---

## 1. 3-Tier `OrderFlow` Scale Benchmarks (`scale_benchmarks_v2.json`)

Measured across the three progressive scale tiers of `TraceLens-RealWorld-Lab` (`Small`: 20 `.py` / 49 total files; `Medium`: 44 `.py` / 98 total files; `Large`: 94 `.py` / 198 total files):

### 1.1 Incremental Discovery Cache Speedups (Cold vs. Warm)

| Tier | `.py` Files | Total Files | Fresh `discover_project` (ms) | Cold `discover_project_incremental` (ms) | Warm `discover_project_incremental` (ms) | Warm Cache Speedup |
|---|---:|---:|---:|---:|---:|---:|
| **Small** | 20 | 49 | `41.16` | `41.71` | `7.38` | **`5.65x`** |
| **Medium** | 44 | 98 | `48.85` | `51.59` | `6.64` | **`7.76x`** |
| **Large** | 94 | 198 | `63.99` | `78.47` | `10.94` | **`7.17x`** |

- Warm incremental discovery reduces `Large` tier (94 `.py` files) AST indexing latency from `78.47 ms` to `10.94 ms` (**`7.17x`** speedup) while maintaining byte-for-byte `fingerprint` and `AstSpan` equivalence with fresh `discover_project()`.

### 1.2 Project Graph & Integrated Investigation Latency / Peak Memory

| Tier | `.py` Files | `graph_ms` | `graph_symbols` | `graph_call_edges` | `graph_peak_kb` | `investigate_cold_ms` | `investigate_warm_ms` | Cold→Warm `investigate` Speedup | `investigate_peak_kb` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Small** | 20 | `74.94` | `90` | `122` | `1,057.2` | `410.94` | `73.78` | `5.57x` | `1,786.6` |
| **Medium** | 44 | `94.21` | `138` | `134` | `1,398.7` | `498.23` | `95.24` | `5.23x` | `2,589.1` |
| **Large** | 94 | `145.00` | `238` | `159` | `2,013.6` | `761.74` | `152.23` | `5.00x` | `3,008.4` |

- **Sub-linear Scaling**: Across a `4.70x` increase in Python files (`20` → `94` `.py`), `graph_ms` grows `1.93x` (`74.94 ms` → `145.00 ms`), `investigate_cold_ms` grows `1.85x` (`410.94 ms` → `761.74 ms`), `investigate_warm_ms` grows `2.06x` (`73.78 ms` → `152.23 ms`), and traced Python allocation peaks stay under `3.0 MB` (`3,008.4 KB`).

---

## 2. Real-World Lab (`OrderFlow` `c727cc5`) End-to-End Timings (`external_validation_v2.json`)

| Operation | Scope | Duration | Peak Traced Memory |
|---|---|---:|---:|
| `investigate` (`c727cc5`, full repo incl. all tiers) | `50` affected symbols, `3` findings, HTML/PDF/SARIF/JSON | `3.6793s` | `311.5 KB` (`peak_cli_tracemalloc_kb`) |
| `bisect` (`is_free_shipping_eligible`) | `2` steps (`cc0e8a4` isolated) | `0.3060s` | — |
| `verify-refactor` (`c2 -> c3` through `c6 -> c7`) | 5 commit-pair checks | `0.1813s` – `0.2597s` | — |
| `history-diff` (`c2 -> c3` through `c6 -> c7`) | 5 commit-pair checks | `0.1881s` – `0.3028s` | — |

---

## 3. External Open-Source Repository Timings (`external_validation_v2.json`)

| Repository | `investigate` (`--read-only` + JSON/SARIF/HTML/PDF) | `verify-refactor` | `history-diff` | Graph Size (`nodes` / `edges`) |
|---|---:|---:|---:|---|
| `pallets/click` (`398f915..433aba8`) | `17.9403s` | `0.7061s` | `2.2003s` | `1,903` / `4,260` |
| `pytest-dev/pluggy` (`2edab5e..0484f3b`) | `4.1563s` | `0.2594s` | `0.4841s` | `574` / `891` |
| `bottlepy/bottle` (`HEAD~5..HEAD`) | `58.1166s` | `0.2767s` | `1.1317s` | `1,052` / `1,399` |
| `pallets/markupsafe` (`HEAD~5..HEAD`) | `2.8649s` | `0.2045s` | `0.3050s` | `154` / `218` |
| `pallets/itsdangerous` (`060bb1c..672971d`) | `3.0191s` | `0.2151s` | `0.3439s` | `193` / `196` |

- `bottle` (`58.1166s` for `investigate`) reflects single-file/large-module AST & symbol-evolution traversal across a monolithic web framework (`1,052` nodes, `1,399` edges) with `src="."`, whereas `src/`-scoped packages (`markupsafe`, `itsdangerous`, `pluggy`) complete full investigation + 4 report exports in `2.86s`–`4.16s`.

---

## 4. Test Suite Verification Runtime

- **Collection**: `162` tests collected in `0.29s` across `15` test files (`pytest -q --collect-only`).
- **Full Suite Execution**: `.venv/bin/pytest -q` → **`162 passed in 305.79s (0:05:05)`** across all `15` test files (Python `3.14.4`, `Linux-7.0.0-48-generic-x86_64-with-glibc2.43`).
