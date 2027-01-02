# Open-Ended Behavioural Discovery — Independent Evaluation Results

**Artifacts:** [discovery_eval_results.json](eval_artifacts/discovery_eval_results.json) · [heldout_seal_manifest.json](eval_artifacts/heldout_seal_manifest.json) · [dataset.py](../../benchmarks/discovery_eval/dataset.py) · [runner.py](../../benchmarks/discovery_eval/runner.py)

## 1. Benchmark Integrity & Seal Verification

- **Disjoint Repository Pool (`8` repos across `27` cases, zero Stage 6–6D overlap):** `marshmallow`, `jmespath`, `cachetools`, `tenacity`, `defusedxml`, `attrs`, `furl`, `humanize`. None of the 10 Stage 6–6D repositories (`EXCLUDED_STAGE6_REPOS`) appear anywhere in the dataset. Stage 6D remains unmodified.
- **Independent Ground Truth (`27 / 27` verified):** All 27 cases passed direct Python execution checks (`verify_eval_ground_truth`) confirming exact pre-fix/post-fix behaviour independently of TraceLens.
- **Zero-Test Masking (`DC-2`):** Zero-test cases (`strip_tests=True`, e.g., `DEV-02`, `HO-03`) strip all repository test files into isolated temporary commits before running TraceLens.
- **Cryptographic Pre-Evaluation Seal (`heldout_seal_manifest.json`):**
  - `sealed_at_utc`: `2027-01-02T09:51:14.254843+00:00`
  - `protocol_sha256`: `b789ecc900fa07f6fc80481a91a5728a0f86f0157b79091ae612f648431c4f55`
  - `dataset_sha256`: `3429c00dcadc7261d449ffc4afbeb123c9989ba83db4e2777665844048fb0d8b`
  - Splits: `dev = 8`, `val = 8`, `held_out = 11` (`HO-01..HO-11`).

## 2. Aggregate Comparison: Open-Ended (`D1–D5`) vs Legacy

| Metric | Legacy (`open_ended=False`) | Open-Ended (`discover_behavioural_bugs`) |
|---|---:|---:|
| Total cases / Positive / Negative / Abstain | `27` / `16` / `8` / `3` | `27` / `16` / `8` / `3` |
| Strict `confirmed_regression` TP (`strict_confirmed_recall`) | `0 / 16` (`0.0%`) | `0 / 16` (`0.0%`) |
| Actionable TP total (`actionable_recall`) | `0 / 16` (`0.0%`) | **`4 / 16` (`25.0%`)** |
| Missed / Abstained Positives (`fn_missed_or_abstained_positive`) | `16 / 16` | `12 / 16` |
| False Positives (`fp_confirmed_regression` / `fp_actionable_on_negative`) | `0` / `0` | **`0` / `0`** (`strict_precision = 1.0`) |
| Verified `equivalent_refactor` on Negatives (`tn_negative_equivalent`) | `0 / 8` | **`2 / 8`** (`VAL-06`, `HO-02`) |
| Honest `UNKNOWN` Abstention on Negatives (`negative_abstained_unknown`) | `8 / 8` | `6 / 8` |
| `DC-8` Out-of-Scope Correct Abstentions (`abstention_dc8_correct`) | `3 / 3` | `3 / 3` |
| Positive Root-Localization Rate (`root_localization_rate`) | `0.0%` | **`25.0%`** (`4 / 16`) |
| Reproducer Execution Validity (`reproducer_valid_count / reproducer_count`) | `0 / 0` (`0.0%`) | **`4 / 4` (`100.0%`)** |
| Epistemic Soundness Violations / Errors | `0` / `0` | **`0` / `0`** |
| Median / P95 / Total Wall-Clock Runtime | `2.148s` / `6.493s` / `84.78s` | `4.482s` / `34.384s` / `179.59s` |

## 3. Per-Split Breakdown

| Split | Mode | Actionable TP / Pos | Actionable Recall | FP (`conf` / `act`) | `tn_equiv` / Neg | `neg_unk` / Neg | DC-8 Abstain | Valid Repros | Median Runtime |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Dev** (`8`) | Legacy | `0 / 5` | `0.00` | `0` / `0` | `0 / 2` | `2 / 2` | `1 / 1` | `0 / 0` | `2.119s` |
| **Dev** (`8`) | Open-Ended | **`3 / 5`** | **`0.60`** | `0` / `0` | `0 / 2` | `2 / 2` | `1 / 1` | **`2 / 2` (`1.00`)** | `2.635s` |
| **Val** (`8`) | Legacy | `0 / 4` | `0.00` | `0` / `0` | `0 / 3` | `3 / 3` | `1 / 1` | `0 / 0` | `2.659s` |
| **Val** (`8`) | Open-Ended | `0 / 4` | `0.00` | `0` / `0` | **`1 / 3`** | `2 / 3` | `1 / 1` | `0 / 0` | `4.184s` |
| **HeldOut** (`11`) | Legacy | `0 / 7` | `0.00` | `0` / `0` | `0 / 3` | `3 / 3` | `1 / 1` | `0 / 0` | `2.148s` |
| **HeldOut** (`11`) | Open-Ended | **`1 / 7`** | **`0.1429`** | `0` / `0` | **`1 / 3`** | `2 / 3` | `1 / 1` | **`2 / 2` (`1.00`)** | `5.376s` |

## 4. Notable Verified Cases & Honest Remaining Limitations

- **Verified Actionable Discoveries:**
  - `DEV-02` (`jmespath` `Functions._func_avg`, `DC-2` tests stripped): Found empty-list divergence with `1/1` verified standalone reproducer (`0` FP, `2.784s`).
  - `DEV-03` (`jmespath` `REVERSE_TYPES_MAP`, `DC-3` dict constant change): Propagated changed literal key `'null'` (`REVERSE_TYPES_MAP['null']`) into forward caller lookup with `matched_root=True` (`2.372s`).
  - `DEV-04` (`cachetools` `Cache.__init__`, `DC-4` stateful constructor): Detected initialization behavioural divergence with `1/1` verified reproducer (`9.782s`).
  - `HO-03` (`jmespath`, `DC-2` held-out zero-test): Detected `2` actionable divergences with `2/2` verified reproducers (`4.907s`).
- **Verified Non-Regressions & Abstentions:**
  - `VAL-06` (`tenacity`) and `HO-02` (`marshmallow`) independently proved `EQUIVALENT` across refactors (`2` and `8` callables respectively).
  - `DEV-08` (`furl` missing `six`), `VAL-08` (`cachetools`), and `HO-11` (`humanize._version` build artifact missing) all abstained honestly (`3/3`) with zero fabricated verdicts.
- **Honest Remaining Discovery Frontier (`12 / 16` Positives Abstained):**
  - Complex framework inheritance / multi-object field protocols (`marshmallow` `Field`/`TimeDelta` schema bindings, `tenacity` retry-state wrappers, `attrs` metaclass decorators) and dynamic import blocks (`DEV-06` `defusedxml` `importlib.import_module`) remain `UNKNOWN` or `UNSUPPORTED` when safe constructor hydration or static effect boundaries cannot establish sound inputs.
  - Because `DEV-02` and `HO-03` have zero repository tests and lack explicit in-code docstrings/assertions, TraceLens classifies them as `unresolved_behavioural_difference` (`actionable_diffs`) rather than over-promoting them to `confirmed_regression` (`strict_confirmed = 0`).
