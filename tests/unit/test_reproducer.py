"""Unit tests for cross-boundary minimal reproducer and patch suggestion builder."""

from __future__ import annotations

from tracelens.investigation.reproducer import build_cross_boundary_reproducers


def test_build_cross_boundary_reproducers_links_signals() -> None:
    verdicts = [
        {
            "file": "src/pricing.py",
            "function": "calculate_discount",
            "status": "DIFFERENT",
            "expr_old": "price // 5 if price >= 100 else 0",
            "expr_new": "price // 5 if price > 100 else 0",
            "verified_witness": {"price": 100},
            "replay_outcome": {"old_value_repr": "20", "new_value_repr": "0", "diverged": True},
        },
        {
            "file": "src/pricing.py",
            "function": "unchanged_fn",
            "status": "EQUIVALENT",
            "verified_witness": None,
        },
    ]
    impact = {"affected_symbols": ["src/checkout.py:apply_total"], "predictive_impact": {"ranked_symbols": [{"symbol": "src/api.py:quote"}]}}
    deps = {"changed_dependencies": [{"name": "pydantic==2.10.0"}]}
    hist = {"bisect_results": [{"first_bad_commit": "abc1234"}]}

    repros = build_cross_boundary_reproducers(
        semantic_verdicts=verdicts,
        impact_analysis=impact,
        dependency_report=deps,
        history_summary=hist,
    )
    assert len(repros) == 1
    r = repros[0]
    assert r["id"] == "REPRO-0001"
    assert r["verified_witness"] == {"price": 100}
    assert r["impacted_callers"] == ["src/checkout.py:apply_total", "src/api.py:quote"]
    assert r["dependency_changes"] == ["pydantic==2.10.0"]
    assert r["origin_commit"] == "abc1234"
    assert "from pricing import calculate_discount" in r["repro_script"]
    assert "calculate_discount(price=100)" in r["repro_script"]
    assert "-    return price // 5 if price > 100 else 0" in r["patch_suggestion"]
    assert "+    return price // 5 if price >= 100 else 0" in r["patch_suggestion"]
