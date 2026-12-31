# TraceLens Stage 6 — Independent Benchmark Audit (`STAGE6_INDEPENDENT_AUDIT.md`)

- **Audited Commit:** `ad5ef9ee4603bbe1fa8c43662a9ba79334facabd`
- **Audited Artifacts:** `docs/validation/STAGE6_BENCHMARK_REPORT.md`, `docs/validation/artifacts_stage6/stage6_results.json`
- **Reproducibility Trial:** Clean isolated re-run saved to `/tmp/stage6_audit_repro.json` (original artifacts preserved untouched).

---

## 1. Executive Summary (Plain English)

All four tools (`TraceLens`, `CrossHair`, `AppMap 4.0.0`, `Pynguin 0.48.0`) genuinely executed in isolated environments, and all reported arithmetic totals (`12/0/0/6`, `5/0/5/5`, `0/0/3/2`, `4/0/8/6`) match independent recalculation from raw JSON. However, the audit uncovered **one ground-truth defect (`S6-07`)**, **self-authored dataset bias (15/18 cases)**, and **tool-scope mismatches** for AppMap, Pynguin, and CrossHair. Therefore, the headline **+50% competitive superiority claim is NOT ready for public `README.md` publication** until `S6-07` is fixed and the benchmark is expanded with independent external OSS bug-fix ground truth.

---

## 2. Independent Recalculation & Reproducibility

| Tool | Original (JSON) TP/FP/FN/TN | Independent Recalc TP/FP/FN/TN | Clean Re-Run Diffs (excl. timing) |
|---|---:|---:|---|
| **TraceLens (`0.1.0`)** | `12 / 0 / 0 / 6` | `12 / 0 / 0 / 6` | `{}` (100% deterministic) |
| **CrossHair (`diffbehavior`)** | `5 / 0 / 5 / 5` | `5 / 0 / 5 / 5` | `{}` (100% deterministic) |
| **AppMap (`4.0.0`)** | `0 / 0 / 3 / 2` | `0 / 0 / 3 / 2` | `{}` (100% deterministic) |
| **Pynguin (`0.48.0`)** | `4 / 0 / 8 / 6` | `4 / 0 / 8 / 6` | `timeout_rate: 0.0556 -> 0.0`, `false_equivalence_rate: 0.60 -> 0.6667` |

---

## 3. Discovered Benchmark & Adapter Weaknesses

1. **HIGH — Ground-truth defect in `S6-07` (`benchmarks/stage6/dataset.py`):**
   - `S6-07` defines `old`: `return 100 if x >= 100 else x` and `new`: `return 100 if x > 100 else x` with `expected_witness={"x": 100}`.
   - For **every integer** (including `x = 100`), both functions return `100` (`apply_cap(100) == 100`).
   - CrossHair (`rc=0`, `"All paths exhausted"`) was **correct** on `x: int`. TraceLens only flagged `S6-07` because probing `x = None` raised `TypeError` with `'>='` vs `'>'` message wording.
   - **Corrected calculation on the 15-case CrossHair set (excluding defective `S6-07`):** TraceLens `TP=9, FP=0, FN=0, TN=5` vs CrossHair `TP=5, FP=0, FN=4, TN=5` (`+80.0%` on this small set, down from `+100.0%`).
2. **HIGH — Self-authored dataset bias:**
   - 15 of 18 cases (`S6-01`..`S6-15`) were authored alongside TraceLens; only 3 (`S6-OF-01`..`S6-OF-03`) come from `TraceLens-RealWorld-Lab` (`OrderFlow`).
3. **HIGH — CrossHair scope mismatch on 4 missed cases:**
   - `S6-01` (omitted default argument `fee=1` vs `50`), `S6-10` (generator), `S6-11` (`async`), and `S6-12` (`None` violating `x: int` annotation) reflect `crosshair diffbehavior` design boundaries rather than silent reasoning errors.
4. **HIGH — AppMap scope mismatch (`3 vs 0`):**
   - AppMap is a runtime trace recorder for existing tests, not an input generator. On `S6-08`, `S6-OF-01`, and `S6-OF-02`, the supplied tests intentionally omit the buggy boundary (`price=100`, `total_cents=5000`, `override=None`).
5. **HIGH — Pynguin scope & budget mismatch (`+200%`):**
   - Pynguin is a single-version test generator (not a regression-diff tool), given only `--maximum-search-time 3`s and marked `applicable=True` on `async`, `eval`, `random`, and `OrderFlow` historical timeouts.
6. **MEDIUM — Evidence-completeness & reproducer asymmetry:**
   - `CrossHairAdapter` left `reproducer_valid=None` without executing CrossHair's counterexamples, and `TraceLensAdapter` awarded `applicable_contract` / `intent_classification` points even on zero-test synthetic cases.

---

## 4. Per-Claim Audit Verdicts

1. **TraceLens standalone accuracy (`100% P / 100% R` on 18 cases):** **VERIFIED WITH LIMITATIONS** — All 12 positives and 6 negatives executed cleanly, but `S6-07` has a defective integer ground-truth witness and 15/18 cases are self-authored.
2. **TraceLens vs CrossHair (`+100%`):** **VERIFIED WITH LIMITATIONS** — Arithmetically verified (`10 vs 5`), but relies on defective `S6-07` (`9 vs 5` = `+80%` excluding `S6-07`) and CrossHair's non-support for omitted defaults/`async`/generators/type-violating `None`.
3. **TraceLens vs Pynguin (`+200%`):** **VERIFIED WITH LIMITATIONS** — Arithmetically verified (`12 vs 4`), but Pynguin was evaluated outside its intended single-version test-generation scope under a 3s search budget.
4. **TraceLens vs AppMap (`3 vs 0`):** **VERIFIED WITH LIMITATIONS** — Arithmetically verified (`3 vs 0`), but reflects input-generation vs trace-recording scope mismatch on weak-test cases.
5. **50% competitive improvement threshold (publication readiness):** **NOT VERIFIED** — Do **not** publish competitive superiority claims in `README.md` until `S6-07` is fixed, AppMap/Pynguin/CrossHair adapters are scoped strictly to comparable tasks, and independent external OSS historical bug-fix cases are added.
