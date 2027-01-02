# TraceLens Stage 6D — Untouched External OSS Benchmark Protocol

**Freeze date:** 2027-01-02 (UTC)  
**Status:** Frozen BEFORE any Stage 6D benchmark execution (`0` prior runs).

## 1. Untouched External OSS Dataset (14 Cases, 0 Synthetic Fixtures)

All 14 cases come exclusively from 3 pure-Python external OSS repositories never previously used in Stage 6, 6B, or 6C (`astanin/python-tabulate`, `hukkin/tomli`, `andialbrecht/sqlparse`):
- **8 Confirmed Regressions/Fixes:** `D6-01` (`tabulate:_isconvertible`), `D6-02` (`tabulate:_format`), `D6-03` (`tomli._parser:loads`), `D6-04` (`tabulate:tabulate`), `D6-05` (`sqlparse:StripCommentsFilter._process`), `D6-06` (`sqlparse:StatementSplitter.process`), `D6-07` (`sqlparse:OutputPHPFilter._process`), `D6-08` (`sqlparse:NameAliasMixin.get_real_name`).
- **6 Equivalent / Non-Regressions:** `D6-09` (`tomli._re:match_to_datetime`), `D6-10` (`tomli._parser:load`), `D6-11` (`tabulate:_format`), `D6-12` (`sqlparse:StatementSplitter._change_splitlevel`), `D6-13` (`sqlparse:StatementSplitter.process`), `D6-14` (`tomli._parser:loads`).

## 2. Protocol & Audit Improvements Over Stage 6C

1. **Zero synthetic bias:** All 14 commits are real historical OSS commits with real test files (`test/test_regression.py`, `test/test_output.py`, `tests/test_error.py`, `tests/test_format.py`, `tests/test_split.py`, `tests/test_parse.py`, `tests/burntsushi.py`, etc.).
2. **Explicit abstention vs equivalence accounting:** Both binary `TN` and strict `tn_strict_equivalent` vs `tn_unknown_abstention` are reported separately for every tool.
3. **Predefined primary comparison target:** Matched-set `F1` relative improvement `(F1_TraceLens - F1_Competitor) / F1_Competitor >= 50%` on shared evaluated cases where competitor `F1 > 0`.
4. **Protocol immutability:** Frozen prior to executing `PYTHONPATH=src .venv/bin/python -m benchmarks.stage6d.runner`.
