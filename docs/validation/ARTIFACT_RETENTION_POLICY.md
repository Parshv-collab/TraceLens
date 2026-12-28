# Validation Artifact Retention Policy

All existing validation artifacts are **preserved intact** in `docs/validation/` as part of the platform's reproducible verification history. Signed/hashed provenance JSON files are never edited after generation.

## 1. Classification

| Artifact Group | Path | Size | Classification | Rationale |
|---|---|---:|---|---|
| Benchmark v3 Summary | `docs/validation/artifacts_v3/benchmark_v3.json` | 32 KB | **Essential evidence** | Primary 8-metric benchmark across controlled lab and OSS cohorts |
| External Validation v2 Summary | `docs/validation/artifacts_v2/external_validation_v2.json` | 19 KB | **Essential evidence** | Aggregate external OSS validation metrics |
| Scale Benchmark v2 Summary | `docs/validation/artifacts_v2/scale_benchmarks_v2.json` | 1.3 KB | **Essential evidence** | Controlled tier scaling timings |
| CLI Validation v1 Logs | `docs/validation/artifacts/` | 264 KB | **Essential evidence** | Original v1 CLI validation records and outputs |
| Raw Investigation Dumps (v2) | `docs/validation/artifacts_v2/ext_*_v2.json`, `orderflow_v2.json` | ~18.4 MB | **Reproducible outputs** | Full investigation JSON payloads; regenerable via `tracelens investigate` / `benchmarks/run_benchmark.py` |
| SARIF Exports (v2) | `docs/validation/artifacts_v2/*.sarif` | ~1.5 MB | **Reproducible outputs** | SARIF 2.1.0 outputs regenerable from investigation runs |
| Presentation Reports (v2) | `docs/validation/artifacts_v2/*.html`, `*.pdf` | ~1.3 MB | **Generated presentation files** | Human-readable HTML/PDF exports regenerable from investigation JSON |

## 2. Exact Regeneration Commands

Run from `<TraceLens-Platform>`:

```bash
# Regenerate Benchmark v3 (fast / full)
.venv/bin/python benchmarks/run_benchmark.py \
  --lab <TraceLens-RealWorld-Lab> \
  --out docs/validation/artifacts_v3/benchmark_v3.json

# Regenerate a single repository investigation + HTML/PDF/SARIF exports
.venv/bin/tracelens investigate <target-repo> \
  --base HEAD~1 --head HEAD \
  --html <out.html> --pdf <out.pdf> --sarif <out.sarif> --out-json <out.json>
```

## 3. Recorded SHA-256 Checksums

| File | SHA-256 |
|---|---|
| `docs/validation/artifacts_v3/benchmark_v3.json` | `d961216462b2d33af43b0177b0a0581ec3496223f4ef3102f8ee2d24d58c4eec` |
| `docs/validation/artifacts_v2/external_validation_v2.json` | `b3220db2b4e85ee2428f1bf2c4d5a21893d7a6547b42e84b0a3382241a76209e` |
| `docs/validation/artifacts_v2/scale_benchmarks_v2.json` | `cac8424754c468fe598cac5266f08ca05633ccafe436dfba45c733b7614b91d1` |
| `docs/validation/artifacts_v2/orderflow_v2.json` | `049dfba1e83d5884c75d66682afe9b28f39c5f1c5d1ea7f4e6a62dcedaf4f72a` |
| `docs/validation/artifacts_v2/orderflow_v2.html` | `2e9f325f37c6d190b941386e5b9287a23f31d23c05c25faee946a7b702256d6d` |
| `docs/validation/artifacts_v2/orderflow_v2.pdf` | `b98bedeaf35e4262fd52d8d23c81fea7cac6dad05052968157b34f7a36ecd95a` |
| `docs/validation/artifacts_v2/orderflow_v2.sarif` | `a0ce31cd779e700987204a83c33cc1e72cd4a0dcfaf64a4bf0577bc4356d2e60` |
| `docs/validation/artifacts_v2/ext_bottle_v2.json` | `db326de6db2348b2751aa260c63d868013e16c3a1d289477444287003600e22e` |
| `docs/validation/artifacts_v2/ext_click_v2.json` | `29801c3ccbb7367969329c5ddb531f8def857f8c97fd6599de43bece7d48b1b8` |
| `docs/validation/artifacts_v2/ext_itsdangerous_v2.json` | `a01e1467be039d29069ea330993cdad3aab4ce003e0e83c50c6418103a983aed` |
| `docs/validation/artifacts_v2/ext_markupsafe_v2.json` | `e7ee83e743fbfe65e51894a63d0a4be48e065d541c3f1708bca4473ac415f2ef` |
| `docs/validation/artifacts_v2/ext_pluggy_v2.json` | `a97c574cb5ec6976bd5be8f4d4b397eae2dcd67e69226944396ec87fa7b84791` |
