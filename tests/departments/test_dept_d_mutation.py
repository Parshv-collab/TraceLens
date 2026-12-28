"""Department D tests: Mutation operators, strict classification, parallel runner, and witness synthesis."""

from __future__ import annotations

import ast
import pytest

from tracelens.contracts import (
    DomainAssumption,
    MutantStatus,
    MutationResult,
    MutationSite,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.mutation.coverage import build_coverage, build_coverage_details
from tracelens.mutation.operators import (
    check_mutant_equivalence,
    filter_equivalent_mutants,
    find_site_records,
    find_sites,
    get_site_metadata,
    make_mutant,
)
from tracelens.mutation.runner import compute_mutation_score, run_mutants
from tracelens.semantic.function_lift import compare_functions
from tracelens.synthesis.test_synth import (
    render_test_file,
    synthesize_regression_tests_from_verdicts,
    synthesize_targeted_mutants_from_witness,
    synthesize_tests_from_mutations,
)


def test_new_mutation_operators_and_site_verification():
    src = (
        '"""Module docstring must not be swapped."""\n'
        "import math\n"
        "\n"
        "def compute(a, b, items, flag):\n"
        '    """Function docstring."""\n'
        "    x = -a\n"
        "    y = +b\n"
        "    z = ~a\n"
        "    bits = (a & b) | (a ^ b)\n"
        "    shifted = a << 2\n"
        '    label = ""\n'
        "    count = 10\n"
        "    sub = items[1:5:2]\n"
        "    neg_sub = items[-2:4]\n"
        "    tags = [1, 2]\n"
        "    mapping = {'k': 1}\n"
        "    p, q = 0, 1\n"
        "    if flag and count > 0:\n"
        "        for i in items:\n"
        "            if i == 0:\n"
        "                break\n"
        "            continue\n"
        "    return x + y + z + bits + shifted + len(label) + len(sub) + len(neg_sub) + len(tags) + len(mapping) + p + q\n"
    )
    sites = find_sites(src, None, "ops.py")
    kinds = {s.kind for s in sites}

    assert "unary_op" in kinds
    assert "op" in kinds
    assert "int" in kinds
    assert "int_dec" in kinds
    assert "str" in kinds
    assert "slice_del_step" in kinds
    assert "slice_lower_inc" in kinds
    assert "slice_lower_dec" in kinds
    assert "slice_upper_inc" in kinds
    assert "slice_upper_dec" in kinds
    assert "col_empty" in kinds
    assert "branch_true" in kinds
    assert "branch_false" in kinds
    assert "break_continue" in kinds
    assert "stmt_swap" in kinds

    # Check unary_op mutations (-a -> +a, +b -> -b, ~a -> a)
    unary_muts = [make_mutant(src, s)[1] for s in sites if s.kind == "unary_op"]
    assert "+a" in unary_muts
    assert "-b" in unary_muts
    assert "a" in unary_muts

    # Check bitwise mutations (& <-> |, ^ <-> &, << <-> >>)
    op_muts = [make_mutant(src, s)[1] for s in sites if s.kind == "op"]
    assert any("|" in m for m in op_muts)
    assert any("&" in m for m in op_muts)
    assert any(">>" in m for m in op_muts)

    # Check boundary constants: 0 <-> 1, 10 -> 11 / 9, "" -> "__tracelens_mut__"
    int_muts = {make_mutant(src, s)[1] for s in sites if s.kind in ("int", "int_dec")}
    assert {"11", "9", "1", "0"}.issubset(int_muts)
    str_muts = {make_mutant(src, s)[1] for s in sites if s.kind == "str"}
    assert "'__tracelens_mut__'" in str_muts

    # Check slice mutations (del step, lower/upper +-1 including negative lower -2 -> -1 / -3)
    slice_muts = {make_mutant(src, s)[1] for s in sites if s.kind.startswith("slice_")}
    assert "1:5" in slice_muts
    assert "2:5:2" in slice_muts
    assert "0:5:2" in slice_muts
    assert "1:6:2" in slice_muts
    assert "1:4:2" in slice_muts
    assert "-1:4" in slice_muts
    assert "-3:4" in slice_muts

    # Check branch simplifications & break/continue swap
    assert any(s.kind == "branch_true" and make_mutant(src, s)[1] == "True" for s in sites)
    assert any(s.kind == "branch_false" and make_mutant(src, s)[1] == "False" for s in sites)
    bc_muts = {make_mutant(src, s)[1] for s in sites if s.kind == "break_continue"}
    assert bc_muts == {"continue", "break"}

    # Check statement swap never touches module docstring or import math
    swap_origs = [s.orig_src for s in sites if s.kind == "stmt_swap"]
    assert swap_origs
    assert all("import math" not in orig for orig in swap_origs)
    assert all("Module docstring" not in orig for orig in swap_origs)
    assert all("Function docstring" not in orig for orig in swap_origs)

    # Check tuple unpacking target (p, q) was NOT mutated by col_empty
    col_origs = [s.orig_src for s in sites if s.kind == "col_empty"]
    assert "[1, 2]" in col_origs
    assert "{'k': 1}" in col_origs
    assert all("p, q" not in orig for orig in col_origs)

    # Check site records & unambiguous verification in make_mutant
    records = find_site_records(src, None, "ops.py")
    assert len(records) == len(sites)
    for rec in records:
        meta = get_site_metadata(src, rec.site)
        assert meta is not None
        assert meta["col_offset"] == rec.col_offset
        assert meta["mut_src"] == rec.mut_src

    stale_site = MutationSite(
        file="ops.py",
        idx=sites[0].idx,
        kind=sites[0].kind,
        arg=sites[0].arg,
        lineno=sites[0].lineno,
        end_lineno=sites[0].end_lineno,
        orig_src="CORRUPTED_ORIG_SRC",
    )
    assert make_mutant(src, stale_site) is None


def test_equivalent_mutant_classification_never_guesses():
    # Independent statement swap `a = x + 1; b = 2` -> `b = 2; a = x + 1` is provably equivalent.
    src = (
        "def calc(x):\n"
        "    a = x + 1\n"
        "    b = 2\n"
        "    return a + b\n"
    )
    sites = find_sites(src, None, "eq.py")
    swap_sites = [s for s in sites if s.kind == "stmt_swap"]
    assert len(swap_sites) == 1

    verdict = check_mutant_equivalence(src, swap_sites[0])
    assert verdict is not None
    assert verdict.status == VerdictStatus.EQUIVALENT

    remaining, eq_results = filter_equivalent_mutants(src, sites, semantic_check=True)
    assert any(r.site == swap_sites[0] and r.status == MutantStatus.EQUIVALENT for r in eq_results)
    assert all(s != swap_sites[0] for s in remaining)
    # Non-equivalent mutations (e.g. a = x + 1 -> a = x - 1) must NOT be tagged equivalent.
    assert any(s.kind == "op" for s in remaining)

    # Unsupported constructs (e.g. string/bitwise) must never be guessed as equivalent.
    bitwise_src = "def mask(x, y):\n    return x & y\n"
    bw_sites = find_sites(bitwise_src, None, "bw.py")
    rem_bw, eq_bw = filter_equivalent_mutants(bitwise_src, bw_sites, semantic_check=True)
    assert eq_bw == []
    assert len(rem_bw) == len(bw_sites)


def test_strict_crash_vs_kill_vs_timeout_separation_pytest(tmp_path):
    (tmp_path / "tests").mkdir()
    # Mutation 1: `a + b` -> `a - b` at `b = 1` produces `0` divisor -> ZeroDivisionError CRASH inside assert!
    # Mutation 2: `1` -> `0` (`int_dec`) produces `ZeroDivisionError` CRASH!
    # Mutation 3: `return val` -> `return None` produces assertion failure -> KILLED!
    # Mutation 4: `while n > 0:` -> `while not n > 0:` infinite loop -> TIMEOUT!
    mod_src = (
        "def div_add(a, b):\n"
        "    denom = b + 1\n"
        "    return a // denom\n"
        "\n"
        "def countdown(n):\n"
        "    while n > 0:\n"
        "        n -= 1\n"
        "    return n\n"
    )
    (tmp_path / "calc.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_calc.py").write_text(
        "import pytest\n"
        "from calc import countdown, div_add\n"
        "def test_div_add_zero():\n"
        "    assert div_add(4, 1) == 2\n"
        "    assert div_add(4, 0) == 4\n"
        "def test_countdown():\n"
        "    assert countdown(2) == 0\n",
        encoding="utf-8",
    )

    sites = find_sites(mod_src, None, "calc.py")
    # Pick specific sites:
    # 1) `b + 1` -> `b - 1` (op on line 2): when b=1, denom=0 -> ZeroDivisionError inside `assert div_add(4, 1) == 2`!
    op_div = next(s for s in sites if s.kind == "op" and s.lineno == 2)
    # 2) `return a // denom` -> `return None` (ret_none on line 3) -> KILLED by assertion!
    ret_site = next(s for s in sites if s.kind == "ret_none" and s.lineno == 3)
    # 3) `n -= 1` -> `n += 1` (op on line 7) -> infinite loop -> TIMEOUT!
    loop_site = next(s for s in sites if s.kind == "op" and s.lineno == 7)

    line_map, imp, _dur = build_coverage(str(tmp_path), "tests", ".", runner="pytest")
    selected = [op_div, ret_site, loop_site]
    items = [
        (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
        for s in selected
    ]
    results = run_mutants(
        str(tmp_path), "tests", items, {"calc.py": mod_src}, timeout=1.5, jobs=1, runner="pytest"
    )
    by_lineno = {r.site.lineno: r for r in results}

    # CRITICAL: ZeroDivisionError inside `assert div_add(4, 1) == 2` MUST be CRASHED, never KILLED!
    assert by_lineno[2].status == MutantStatus.CRASHED
    assert by_lineno[3].status == MutantStatus.KILLED
    assert by_lineno[7].status == MutantStatus.TIMEOUT

    score = compute_mutation_score(results)
    assert score["total"] == 3
    assert score["evaluable"] == 3
    assert score["counts"]["killed"] == 1
    assert score["counts"]["crashed"] == 1
    assert score["counts"]["timeout"] == 1
    assert score["assertion_killed_score"] == 33.3
    assert score["non_passing_rate"] == 100.0

    # When ONLY crashes/timeouts exist, assertion_killed_score must be 0.0%.
    crash_only_score = compute_mutation_score([by_lineno[2], by_lineno[7]])
    assert crash_only_score["assertion_killed_score"] == 0.0
    assert crash_only_score["non_passing_rate"] == 100.0


def test_pytest_collection_importerror_is_crashed_and_raises_is_killed(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "FLAG = 1\n"
        "def check(x):\n"
        "    if x < 0:\n"
        "        raise ValueError('bad')\n"
        "    return x\n"
    )
    (tmp_path / "mod.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_mod.py").write_text(
        "import pytest\n"
        "from mod import FLAG, check\n"
        "if FLAG == 0:\n"
        "    import nonexistent_module_xyz\n"
        "def test_check_raises():\n"
        "    with pytest.raises(ValueError):\n"
        "        check(-1)\n"
        "def test_check_ok():\n"
        "    assert check(3) == 3\n",
        encoding="utf-8",
    )

    sites = find_sites(mod_src, None, "mod.py")
    # Mutating `FLAG = 1` -> `FLAG = 0` triggers ImportError during pytest collection!
    flag_zero = next(s for s in sites if s.kind == "int" and s.lineno == 1)
    # Mutating `if x < 0:` -> `if False:` makes `pytest.raises(ValueError)` fail (DID NOT RAISE)!
    branch_false = next(s for s in sites if s.kind == "branch_false" and s.lineno == 3)

    items = [
        (flag_zero, "ALL"),
        (branch_false, ("tests/test_mod.py::test_check_raises", "tests/test_mod.py::test_check_ok")),
    ]
    results = run_mutants(
        str(tmp_path), "tests", items, {"mod.py": mod_src}, timeout=5.0, jobs=1, runner="pytest"
    )
    assert results[0].status == MutantStatus.CRASHED
    assert results[1].status == MutantStatus.KILLED


def test_unittest_runner_crash_vs_kill_and_equivalent_score(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "def fn(a, b):\n"
        "    x = a + 1\n"
        "    y = 2\n"
        "    d = b + 1\n"
        "    return (x + y) // d\n"
    )
    (tmp_path / "u_mod.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_u.py").write_text(
        "import unittest, u_mod\n"
        "class T(unittest.TestCase):\n"
        "    def test_fn(self):\n"
        "        self.assertEqual(u_mod.fn(1, 1), 2)\n",
        encoding="utf-8",
    )

    details = build_coverage_details(str(tmp_path), "tests", ".", runner="unittest")
    assert details["runner"] == "unittest"
    assert details["covered_lines_count"] >= 4

    sites = find_sites(mod_src, None, "u_mod.py")
    # `b + 1` -> `b - 1` (d=0 -> ZeroDivisionError -> unittest ERROR -> CRASHED)
    crash_site = next(s for s in sites if s.kind == "op" and s.lineno == 4)
    # `return ...` -> `return None` -> unittest FAIL -> KILLED
    kill_site = next(s for s in sites if s.kind == "ret_none" and s.lineno == 5)
    # `x = a + 1; y = 2` swap -> EQUIVALENT
    eq_site = next(s for s in sites if s.kind == "stmt_swap")

    items = [
        (crash_site, ("tests.test_u.T.test_fn",)),
        (kill_site, ("tests.test_u.T.test_fn",)),
        (eq_site, ("tests.test_u.T.test_fn",)),
    ]
    results = run_mutants(
        str(tmp_path),
        "tests",
        items,
        {"u_mod.py": mod_src},
        timeout=5.0,
        workers=2,
        semantic_check=True,
        runner="unittest",
    )
    assert [r.site for r in results] == [crash_site, kill_site, eq_site]
    assert results[0].status == MutantStatus.CRASHED
    assert results[1].status == MutantStatus.KILLED
    assert results[2].status == MutantStatus.EQUIVALENT
    assert results[2].equivalent_reason

    score = compute_mutation_score(results)
    assert score["equivalent"] == 1
    assert score["assertion_killed_score"] == 33.3
    assert score["equivalent_excluded_score"] == 50.0


def test_parallel_execution_deterministic_and_survived_explanations(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "def tier(score):\n"
        "    if score >= 50:\n"
        "        return 1\n"
        "    return 0\n"
    )
    (tmp_path / "tier.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_tier.py").write_text(
        "from tier import tier\n"
        "def test_low():\n"
        "    assert tier(10) == 0\n"
        "def test_high():\n"
        "    assert tier(90) == 1\n",
        encoding="utf-8",
    )

    line_map, imp, dur = build_coverage(str(tmp_path), "tests", ".", runner="pytest")
    sites = find_sites(mod_src, None, "tier.py")
    items = [
        (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
        for s in sites
    ]

    r_seq = run_mutants(
        str(tmp_path), "tests", items, {"tier.py": mod_src}, max(5.0, 3.0 * dur), workers=1, semantic_check=True, runner="pytest"
    )
    r_par = run_mutants(
        str(tmp_path), "tests", items, {"tier.py": mod_src}, max(5.0, 3.0 * dur), workers=2, semantic_check=True, runner="pytest"
    )

    assert [(r.site, r.status) for r in r_seq] == [(r.site, r.status) for r in r_par]
    for r in r_par:
        assert r.duration_ms is not None and r.duration_ms >= 0.0
        if r.status == MutantStatus.SURVIVED:
            assert r.explanation
            assert "tier.py" in r.explanation
            assert "survived" in r.explanation.lower()
            if r.site.kind == "cmp":
                assert "score=50" in r.explanation


def test_witness_to_regression_test_and_class_method_synthesis(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "class PricingService:\n"
        "    def __init__(self, tax=0):\n"
        "        self.tax = tax\n"
        "\n"
        "    def fee(self, total):\n"
        "        if total >= 100:\n"
        "            return 0 + self.tax\n"
        "        return 15 + self.tax\n"
        "\n"
        "    @staticmethod\n"
        "    def tier_code(score):\n"
        "        if score >= 50:\n"
        "            return 1\n"
        "        return 0\n"
    )
    (tmp_path / "service.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_service.py").write_text(
        "from service import PricingService\n"
        "def test_fee():\n"
        "    svc = PricingService()\n"
        "    assert svc.fee(50) == 15\n"
        "    assert svc.fee(150) == 0\n"
        "def test_tier_code():\n"
        "    assert PricingService.tier_code(10) == 0\n"
        "    assert PricingService.tier_code(90) == 1\n",
        encoding="utf-8",
    )

    # 1) Targeted mutants from witness on class method PricingService.fee and staticmethod tier_code
    targeted_fee = synthesize_targeted_mutants_from_witness(
        mod_src,
        {"total": 100},
        rel_path="service.py",
        function_name="PricingService.fee",
        root=str(tmp_path),
        module_name="service",
    )
    assert any(m.site.kind == "cmp" and m.semantic_verdict.verified_witness == {"total": 100} for m in targeted_fee)

    synth_fee = synthesize_tests_from_mutations(
        str(tmp_path), {"service.py": mod_src}, targeted_fee[:2], framework="pytest"
    )
    assert synth_fee
    assert all(t.verified_passes_original and t.verified_kills_mutant for t in synth_fee)
    assert any("PricingService()" in t.code and "obj.fee(total=100)" in t.code for t in synth_fee)

    # 2) Direct witness-to-regression-test synthesis from Dept B SemanticVerdict (pytest & unittest)
    old_fn = "def gate(x):\n    if x >= 10:\n        return 1\n    return 0\n"
    new_fn = "def gate(x):\n    if x > 10:\n        return 1\n    return 0\n"
    verdict = compare_functions(old_fn, new_fn, assumptions=DomainAssumption(var_types={"x": "int"}))
    assert verdict.status == VerdictStatus.DIFFERENT
    assert verdict.verified_witness == {"x": 10}

    reg_pytest = synthesize_regression_tests_from_verdicts(
        [verdict],
        "gate_mod",
        function_name="gate",
        old_source=old_fn,
        new_source=new_fn,
        framework="pytest",
    )
    assert len(reg_pytest) == 1
    assert reg_pytest[0].verified_passes_original is True
    assert reg_pytest[0].verified_kills_mutant is True
    assert "assert gate(x=10) == 1" in reg_pytest[0].code

    reg_unittest = synthesize_regression_tests_from_verdicts(
        [verdict],
        "gate_mod",
        function_name="gate",
        old_source=old_fn,
        new_source=new_fn,
        framework="unittest",
    )
    assert len(reg_unittest) == 1
    assert reg_unittest[0].verified_passes_original is True
    assert reg_unittest[0].verified_kills_mutant is True
    assert "self.assertEqual(gate(x=10), 1)" in reg_unittest[0].code
    rendered = render_test_file(reg_unittest, framework="unittest")
    assert "unittest.main()" in rendered

    # 3) Class method with required __init__ args via class_init_args
    svc_verdict = SemanticVerdict(
        expr_old="total >= 100",
        expr_new="total > 100",
        status=VerdictStatus.DIFFERENT,
        reason="Boundary difference at 100",
        verified_witness={"total": 100},
    )
    reg_cls = synthesize_regression_tests_from_verdicts(
        [svc_verdict],
        "service",
        root=str(tmp_path),
        function_name="PricingService.fee",
        file="service.py",
        framework="pytest",
        class_init_args={"PricingService": {"tax": 5}},
    )
    assert len(reg_cls) == 1
    assert reg_cls[0].verified_passes_original is True
    assert "PricingService(tax=5)" in reg_cls[0].code
    assert "assert obj.fee(total=100) == 5" in reg_cls[0].code
