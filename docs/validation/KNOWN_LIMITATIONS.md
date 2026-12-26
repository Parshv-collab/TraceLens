# Known Limitations

1. **Pure Function Subset Only**: `function_lift.py` supports sequential, `if/elif/else`, local assignments, and `return` over `int`/`bool`/`None`. Real-world functions using loops (`for`/`while`), calls, `raise`/`try`, `str`/container operations, or `self` mutation are honestly reported as `UNSUPPORTED` (observed on 20/20 changed functions in `click` and 4/4 in `pluggy`).
2. **Z3 FloorDiv/Mod Deferral**: `Z3Backend` defers `FloorDiv` (`//`) and `Mod` (`%`) to `builtin-boundary` so Z3's Euclidean division semantics cannot diverge from Python's floor division on negative numbers.
3. **First-Parent Bisect**: `semantic_bisect()` uses `git rev-list --first-parent --reverse`, so changes inside non-first-parent merge branches are attributed to the merge commit.
4. **Test Synthesis Scope**: `synthesize_tests_from_mutations()` synthesizes tests for top-level functions whose parameters are covered by the verified expression witness.
5. **No OS Sandbox**: Child subprocesses and `RLIMIT_AS`/`RLIMIT_CPU` bound resources but do not replace container/microVM isolation.
