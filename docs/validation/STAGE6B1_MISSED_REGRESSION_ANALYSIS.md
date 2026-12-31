# TraceLens Stage 6B.1 — Missed Regression Investigation & Architectural Diagnosis

**Date:** 2026-12-31  
**Baseline Commit:** `8d855e980ae81431fce91e54feee684ba1ff0202`  
**Scope:** All 9 false negatives (`FN = 9`) from Stage 6B (`6 / 15` recall, `F1 = 0.5455`), plus investigation of the `held_out` F1 drop (`0.3333` vs `0.5714` dev / `0.6667` val).

---

## 1. Executive Summary

TraceLens missed 9 of 15 confirmed historical OSS regressions in Stage 6B. Inspecting every raw execution log (`docs/validation/artifacts_stage6b/raw_runs/tracelens/*.txt`) and running read-only diagnostics on the failing cases reveals that the 9 misses are **not** random — they stem from **4 general, architectural weaknesses**:

1. **Missing `conftest.py` fixture staging in `test_diff_validator.py` (3 cases: `OSS-05`, `OSS-08`, `OSS-12`)** — When isolating test files into `/tmp/tl_hist_tests/<tree_subdir>/` inside `OsSandbox`, `conftest.py` files were not copied, causing `pytest` fixture setup errors on both `old_tree` and `new_tree`.
2. **Pre-sandbox `eff_prof.has_blocking_sinks` gate blocking `test_diff_validator.py` (2 cases: `OSS-14`, `OSS-23`)** — `fix_validator.py` rejected `PluginManager.register` (`call:setattr`) and `PluginManager.load_setuptools_entrypoints` (`call:importlib.metadata.distributions`) before the sandboxed test-diff runner could execute the commit's own isolated tests inside Bubblewrap (`OsSandbox`).
3. **`unittest` camelCase test blindness & dotted-method resolution failure (1 case: `OSS-04`)** — `intent_analyzer.py:_extract_test_specs` filtered `node.name.startswith("test_")`, missing `unittest` methods such as `testAnonWildcard`, while `fix_validator.py:_HIST_WORKER_SCRIPT` resolved `Router.add` as `getattr(mod, "add")` instead of traversing `Router.add`.
4. **Code-only (zero-changed-test) class-inheritance, proxy-type, and relative-import blind spots (2 cases: `OSS-09`, `OSS-10`) + `OSS-11` (`conftest.py` fixture error)** — Commits without modified test files (`OSS-09`, `OSS-10`) rely entirely on callable extraction, package-aware imports, and input exploration:
   - `diff_runner.py` fails on package `__init__.py` relative imports (`from ._native import ...`).
   - `input_explorer.py` does not synthesize proxy objects (`__class__ = str` with `__html__`) when AST diffs change `x.__class__` to `type(x)` or check `hasattr(...)`.
   - `_extract_target_sig` refuses inherited classes (`TimestampSigner(Signer)`), preventing sandboxed differential execution of `unsign` / `timestamp_to_datetime`.

---

## 2. Nine-Case Missed Regression Investigation Table

| Case | Split | Historical Defect | Expected Discovery | Actual Result | Failure Location | Root Cause | Evidence | Fix Direction | Confidence |
|---|---|---|---|---|---|---|---|---|---|
| **OSS-05** (`click@c53d3732b9`) | `development` | `Option.get_error_hint` formatted `envvar=['A','B']` via `repr(list)` instead of `'A', 'B'` | `VALIDATED_HISTORICAL_FIX` with `test_show_envvar_empty` / `test_missing_envvar_sequence` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/test_diff_validator.py` (`_run_side`) | `tests/test_options.py` copied to `/tmp/tl_hist_tests/` without `tests/conftest.py`, causing 12 pytest fixture `ERROR`s on both `old_tree` and `new_tree` | Diagnostic run: `664 deselected, 12 errors in 0.36s` on `new_tree` | Stage parent `conftest.py` files (and local test helpers) into `/tmp/tl_hist_tests/<tree_subdir>/` | **Proven** |
| **OSS-11** (`pluggy@8051a4dd76`) | `development` | `PluginManager.unregister` used `assert` (no-op under `-O`, `AssertionError` instead of `TypeError`) | `VALIDATED_HISTORICAL_FIX` with `test_register` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/test_diff_validator.py` (`_run_side`) | `testing/test_pluginmanager.py` copied without `testing/conftest.py`, causing 26 pytest fixture `ERROR`s on `new_tree` | Diagnostic run: `30 deselected, 26 errors in 0.14s` on `new_tree` | Stage `conftest.py` hierarchy alongside `test_files` | **Proven** |
| **OSS-12** (`pluggy@ccae6b9e72`) | `validation` | `PluginManager.unregister` corrupted registry when `plugin` and `name` disagreed | `VALIDATED_HISTORICAL_FIX` with `test_unregister_plugin_and_name_must_agree` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/test_diff_validator.py` (`_run_side`) | `testing/conftest.py` missing in `/tmp/tl_hist_tests/`, causing 1 fixture `ERROR` on `new_tree` | Diagnostic run: `54 deselected, 1 error in 0.12s` on `new_tree` | Stage `conftest.py` hierarchy alongside `test_files` | **Proven** |
| **OSS-08** (`pluggy@3d5417a4ef`) | `held_out` | `PluginManager.subset_hook_caller` failed to exclude plugin when `specname` was used | `VALIDATED_HISTORICAL_FIX` with `test_subset_hook_caller_with_specname` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/test_diff_validator.py` (`_run_side`) | Same `testing/conftest.py` omission in `/tmp/tl_hist_tests/` | `raw_runs/tracelens/OSS-08.txt`: `test_specs` present, `Class 'PluginManager.__init__' requires constructor arguments` | Stage `conftest.py` hierarchy alongside `test_files` | **Proven** |
| **OSS-14** (`pluggy@2e3774328e`) | `held_out` | `PluginManager.register(None)` raised `TypeError` instead of returning `None` | `VALIDATED_HISTORICAL_FIX` with `test_register_ignores_none` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/fix_validator.py:332-337` | `eff_prof.has_blocking_sinks` (`call:setattr`) exited before `_try_changed_tests_result` could run `test_register_ignores_none` inside `OsSandbox` | `raw_runs/tracelens/OSS-14.txt`: `Blocking side-effect sinks detected (PluginManager.register (call:setattr))` | Allow `test_diff_validator` to run inside `OsSandbox` even when `eff_prof.has_blocking_sinks` is True (recording warning in `limitations`) | **Proven** |
| **OSS-23** (`pluggy@e108fa4490`) | `held_out` | `load_setuptools_entrypoints` checked truthiness of registered plugin (`FalsyPlugin`) | `VALIDATED_HISTORICAL_FIX` with `test_load_setuptools_instantiation` | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/history_intel/fix_validator.py:332-337` | `eff_prof.has_blocking_sinks` (`call:importlib.metadata.distributions`) exited before `test_diff_validator` | `raw_runs/tracelens/OSS-23.txt`: `Blocking side-effect sinks detected (... call:importlib.metadata.distributions)` | Allow `test_diff_validator` inside `OsSandbox` when `test_specs` exist | **Proven** |
| **OSS-04** (`bottle@da7e372f21`) | `held_out` | `Router.add` raised `KeyError: 'anon0'` on filtered anonymous route wildcards | `VALIDATED_HISTORICAL_FIX` with `testAnonWildcard` | `HISTORICAL_ANALYSIS_ERROR` | `src/tracelens/history_intel/intent_analyzer.py:174,179` & `fix_validator.py:67` | (1) `startswith("test_")` ignored `def testAnonWildcard(self)`; (2) `_HIST_WORKER_SCRIPT` looked up `bottle.add` instead of `bottle.Router.add` | `git show da7e372f21`: `def testAnonWildcard(self):`; `raw_runs/OSS-04.txt`: `Callable add not found in bottle` | Support `test` prefix (`unittest` camelCase) + `assert*` calls in `_extract_test_specs`; resolve dotted `Class.method` in worker | **Proven** |
| **OSS-10** (`markupsafe@7add29c77b`) | `development` | `escape()` checked `s.__class__ is str`, crashing on `StrProxy` with `__class__ = str` and `__html__()` | `DIFFERENT` / `VALIDATED_HISTORICAL_FIX` with proxy witness | `UNSUPPORTED` / `FIX_NOT_CONFIRMED` | `src/tracelens/semantic/diff_runner.py` & `input_explorer.py` | (1) `diff_runner` failed with `ImportError: attempted relative import` on `__init__.py`; (2) `input_explorer` lacked proxy/custom-object probes when `.__class__` / `type()` changed; (3) no changed tests in commit | `raw_runs/OSS-10.txt`: `ImportError: attempted relative import`; `Stage 5C` tested `{0,1,-1,'','__html__',[],{},None}` | Package-aware snapshot support in `diff_runner`; AST-guided proxy/custom-object & boundary input synthesis in `input_explorer` | **Strongly supported** |
| **OSS-09** (`itsdangerous@37f09970fa`) | `validation` | `TimestampSigner.unsign` leaked `ValueError: year must be in 1..9999` on huge timestamps | `DIFFERENT` / `VALIDATED_HISTORICAL_FIX` on extreme timestamp input | `HISTORICAL_ANALYSIS_UNSUPPORTED` | `src/tracelens/semantic/diff_runner.py` (`_extract_target_sig`) & `input_explorer.py` | `TimestampSigner` inherits from `Signer` (`Class 'TimestampSigner' inherits from external base classes`); no changed tests in commit; extreme-int/exception-catching boundary not explored | `raw_runs/OSS-09.txt`: `Class 'TimestampSigner' inherits from external base classes` | Support same-package/same-file base-class resolution for constructor extraction + exception-boundary input probing | **Strongly supported** |

---

## 3. Held-Out Performance Drop Investigation (Part 3)

**Observed Stage 6B F1 by split:**
- `development`: `0.5714` (`TP=2, FP=0, FN=3, TN=3`)
- `validation`: `0.6667` (`TP=3, FP=1, FN=2, TN=2`)
- `held_out`: `0.3333` (`TP=1, FP=0, FN=4, TN=3`)

**Why `held_out` dropped:**
The drop was **not** caused by overfitting to `development` cases or benchmark label bias. Instead, 4 of the 5 positive `held_out` cases (`OSS-04`, `OSS-08`, `OSS-14`, `OSS-23`) happened to hit three general engine seams simultaneously:
1. `test_diff_validator.py` omitted `conftest.py` (`OSS-08`, plus `OSS-05` in dev and `OSS-12` in val).
2. `fix_validator.py` blocked `test_diff_validator.py` on `setattr` / `importlib.metadata` (`OSS-14`, `OSS-23`).
3. `intent_analyzer.py` missed `unittest` camelCase methods (`OSS-04`).

Notice the distinction between **genuine engine weaknesses** (all 4 grouped weaknesses above affect real-world Python repos broadly) and **evaluation limitations** (in Stage 6B, `OSS-16` was a real `DeprecationWarning` text change detected by Tier 2 that the Stage 6B adapter counted as `FP=1` because it did not check intent).

---

## 4. Prioritised Upgrade Programme (Part 4)

| Priority | Improvement | Missed Cases Addressed | Generality & Impact | False-Positive Risk |
|---:|---|---|---|---|
| **P1** | **Sandboxed Test-Diff Runner (`conftest.py` + helper staging & `OsSandbox` bypass of static sink early-exit when `test_specs` exist)** | `OSS-05`, `OSS-08`, `OSS-11`, `OSS-12`, `OSS-14`, `OSS-23` (6/9) | Unlocks `pytest` fixture-based repos (`click`, `pluggy`, etc.) and commits touching `setattr`/`importlib` inside Bubblewrap | **Very low** — requires `DOCUMENTED_INTENT` + deterministic `old_fail` & `new_pass` |
| **P2** | **`unittest` camelCase test discovery + dotted `Class.method` resolution** | `OSS-04` (1/9) | Supports `unittest.TestCase` repos (`bottle`, stdlib-style suites) and class-method workers | **Very low** |
| **P3** | **AST-guided Boundary, Proxy & Exception-Catching Input Exploration (`input_explorer.py`)** | `OSS-10`, `OSS-09` (2/9) + **zero-test bugs** | Synthesizes custom proxy objects (`__class__`/attribute hooks), large-int/overflow values, and malformed delimiter strings (`"a;b"`) from AST diffs | **Low** — all candidates are verified by 3x sandboxed differential replay |
| **P4** | **Package-context support in `diff_runner.py` & inherited class instantiation** | `OSS-10`, `OSS-09` (enables Tier 2 on packages & subclasses) | Eliminates `attempted relative import` and same-file/same-package base-class rejections | **Low** — executes strictly inside `OsSandbox` |
