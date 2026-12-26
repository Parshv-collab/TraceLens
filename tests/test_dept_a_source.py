"""Comprehensive unit and integration tests for Milestone M2A (Department A — Source & Change Intelligence)."""

import ast
import json
import os
import subprocess

import pytest

from tracelens.contracts import SCHEMA_VERSION
from tracelens.source import (
    AstFileDiff,
    AstNodeEdit,
    ChangeImpact,
    ProjectGraph,
    SymbolInfo,
    build_project_graph,
    changed_lines,
    changed_renames,
    compute_change_impact,
    diff_ast_sources,
    diff_source_trees,
    discover_project,
    discover_project_incremental,
    get_commit_metadata,
    get_file_at_revision,
    get_raw_diff,
    load_source_cache,
    parse_diff_renames,
    save_source_cache,
)


def _init_git_repo(path):
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def test_ast_diff_detects_rename_move_signature_body_add_remove():
    old_src = (
        "def compute_tax(amount):\n"
        "    if amount <= 0:\n"
        "        return 0\n"
        "    return (amount * 8) // 100\n"
        "\n"
        "def alpha(x):\n"
        "    return x + 1\n"
        "\n"
        "def beta(x):\n"
        "    return x * 2\n"
        "\n"
        "def obsolete():\n"
        "    return 42\n"
        "\n"
        "class Order:\n"
        "    def total(self, price, qty):\n"
        "        return price * qty\n"
        "    def label(self):\n"
        "        return 'order'\n"
    )
    new_src = (
        "def newly_added(z):\n"
        "    return z - 1\n"
        "\n"
        "def beta(x):\n"
        "    return x * 2\n"
        "\n"
        "def alpha(x):\n"
        "    return x + 1\n"
        "\n"
        "def calculate_tax(subtotal):\n"
        "    if subtotal <= 0:\n"
        "        return 0\n"
        "    return (subtotal * 8) // 100\n"
        "\n"
        "class Order:\n"
        "    def total(self, price, qty, tax=0):\n"
        "        return price * qty + tax\n"
        "    def label(self):\n"
        "        return 'ORD'\n"
    )

    diff = diff_ast_sources(old_src, new_src, rel_path="billing.py")
    assert isinstance(diff, AstFileDiff)
    by_kind = {}
    for e in diff.edits:
        by_kind.setdefault(e.edit_kind, []).append(e)

    # Renamed with param rename and shifted lines
    assert any(
        e.symbol_old == "compute_tax" and e.symbol_new == "calculate_tax" and e.similarity >= 0.95
        for e in by_kind.get("renamed", [])
    )
    # Reordered alpha / beta detected as moved
    assert any(
        e.symbol_old in ("alpha", "beta") and e.symbol_new == e.symbol_old
        for e in by_kind.get("moved", [])
    )
    # Method signature changed
    assert any(
        e.symbol_old == "Order.total" and e.symbol_new == "Order.total"
        for e in by_kind.get("signature_changed", [])
    )
    # Method body modified
    assert any(
        e.symbol_old == "Order.label" and e.symbol_new == "Order.label"
        for e in by_kind.get("body_modified", [])
    )
    # Added and removed
    assert any(e.symbol_new == "newly_added" for e in by_kind.get("added", []))
    assert any(e.symbol_old == "obsolete" for e in by_kind.get("removed", []))
    assert "Order" in diff.unchanged_symbols

    # JSON round-trip
    d = diff.to_dict()
    assert json.loads(json.dumps(d)) == d


def test_ast_diff_insert_above_does_not_falsely_mark_moved_and_handles_syntax_error():
    old_src = "def keep_me(x):\n    return x + 1\n"
    new_src = "def helper(y):\n    return y * 2\n\ndef keep_me(x):\n    return x + 1\n"
    diff = diff_ast_sources(old_src, new_src, rel_path="mod.py")
    assert diff.unchanged_symbols == ("keep_me",)
    assert [e.edit_kind for e in diff.edits] == ["added"]

    bad_diff = diff_ast_sources(old_src, "def broken(:\n    pass\n", rel_path="bad.py")
    assert bad_diff.syntax_error is not None
    assert bad_diff.edits == ()

    bad_old = diff_ast_sources("def broken(:\n    pass\n", old_src, rel_path="bad.py")
    assert bad_old.syntax_error is not None

    # Method moved across classes in same file
    cls_old = "class A:\n    def helper(self, x):\n        return x * 3 + 1\n\nclass B:\n    pass\n"
    cls_new = "class A:\n    pass\n\nclass B:\n    def helper(self, x):\n        return x * 3 + 1\n"
    cls_diff = diff_ast_sources(cls_old, cls_new, rel_path="cls.py")
    assert any(
        e.edit_kind == "moved" and e.symbol_old == "A.helper" and e.symbol_new == "B.helper"
        for e in cls_diff.edits
    )


def test_diff_source_trees_detects_cross_file_move_and_rename():
    old_files = {
        "a.py": "def compute_discount(price, rate):\n    if price <= 0:\n        return 0\n    return (price * rate) // 100\n",
        "b.py": "def stay():\n    return 1\n",
    }
    new_files = {
        "a.py": "",
        "b.py": "def stay():\n    return 1\n",
        "c.py": "def calc_discount(amount, pct):\n    if amount <= 0:\n        return 0\n    return (amount * pct) // 100\n",
    }
    tree_diff = diff_source_trees(old_files, new_files)
    assert len(tree_diff["cross_file_moves"]) == 1
    mv = tree_diff["cross_file_moves"][0]
    assert mv["file_old"] == "a.py"
    assert mv["file_new"] == "c.py"
    assert mv["symbol_old"] == "compute_discount"
    assert mv["symbol_new"] == "calc_discount"
    assert mv["similarity"] >= 0.95
    assert json.loads(json.dumps(tree_diff)) == tree_diff


def test_project_graph_src_layout_relative_imports_inheritance_and_impact(tmp_path):
    (tmp_path / "src" / "myapp" / "sub").mkdir(parents=True)
    (tmp_path / "tests").mkdir()

    (tmp_path / "src" / "myapp" / "__init__.py").write_text(
        "from .core import BaseEngine\n", encoding="utf-8"
    )
    (tmp_path / "src" / "myapp" / "core.py").write_text(
        "def leaf_rule(x):\n"
        "    return x + 1\n"
        "\n"
        "class BaseEngine:\n"
        "    def step(self, x):\n"
        "        return leaf_rule(x)\n"
        "    def run(self, x):\n"
        "        return self.step(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "myapp" / "sub" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "src" / "myapp" / "sub" / "worker.py").write_text(
        "from .. import BaseEngine\n"
        "\n"
        "class FastEngine(BaseEngine):\n"
        "    def run(self, x):\n"
        "        return super().run(x) + self.extra(x)\n"
        "    def extra(self, x):\n"
        "        return x * 2\n"
        "\n"
        "def extra(x):\n"
        "    return x + 1\n"
        "\n"
        "def dynamic_dispatch(cb):\n"
        "    return cb()\n"
        "\n"
        "def shadowed_cb(extra):\n"
        "    return extra()\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_worker.py").write_text(
        "from myapp.sub.worker import FastEngine\n"
        "\n"
        "def test_fast():\n"
        "    eng = FastEngine()\n"
        "    assert eng.run(3) == 10\n",
        encoding="utf-8",
    )

    graph = build_project_graph(str(tmp_path))
    assert isinstance(graph, ProjectGraph)
    assert "myapp.core:BaseEngine.run" in graph.symbols
    assert "myapp.sub.worker:FastEngine" in graph.symbols
    assert graph.class_bases["myapp.sub.worker:FastEngine"] == ("myapp.core:BaseEngine",)

    # self.step() inside BaseEngine.run -> BaseEngine.step
    assert ("myapp.core:BaseEngine.run", "myapp.core:BaseEngine.step", "self_method") in graph.call_edges
    # super().run() inside FastEngine.run -> BaseEngine.run
    assert ("myapp.sub.worker:FastEngine.run", "myapp.core:BaseEngine.run", "super_method") in graph.call_edges
    # eng = FastEngine(); eng.run(3) -> FastEngine.run
    assert ("tests.test_worker:test_fast", "myapp.sub.worker:FastEngine.run", "local_var_method") in graph.call_edges
    # Dynamic callback cb() and shadowed param extra() -> unresolved
    assert ("myapp.sub.worker:dynamic_dispatch", "unresolved", "unresolved") in graph.call_edges
    assert ("myapp.sub.worker:shadowed_cb", "unresolved", "unresolved") in graph.call_edges

    # Def-use tracking
    leaf_sym = graph.symbols["myapp.core:leaf_rule"]
    assert "x" in leaf_sym.defs
    assert "x" in leaf_sym.refs

    # Transitive change impact from line 2 of core.py (leaf_rule)
    impact = compute_change_impact(graph, {"src/myapp/core.py": {2}})
    assert isinstance(impact, ChangeImpact)
    assert impact.directly_changed_symbols == ("myapp.core:leaf_rule",)
    assert "myapp.core:BaseEngine.step" in impact.affected_symbols
    assert "myapp.core:BaseEngine.run" in impact.affected_symbols
    assert "myapp.sub.worker:FastEngine.run" in impact.affected_symbols
    assert "tests.test_worker:test_fast" in impact.affected_symbols
    assert "tests/test_worker.py" in impact.affected_tests
    assert impact.impact_paths["tests.test_worker:test_fast"][0] == "myapp.core:leaf_rule"
    assert impact.evidence_id.startswith("EV-A-")
    assert json.loads(json.dumps(impact.to_dict())) == impact.to_dict()


def test_realworld_lab_orderflow_graph_and_impact_readonly():
    lab = "/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab"
    if not os.path.isdir(lab):
        pytest.skip("TraceLens-RealWorld-Lab not present")

    graph = build_project_graph(lab)
    assert "orderflow.service:OrderService.place_order" in graph.symbols
    assert "orderflow.pricing:compute_tier_discount_pct" in graph.symbols
    assert (
        "orderflow.service:OrderService.place_order",
        "orderflow.pricing:compute_tier_discount_pct",
        "imported",
    ) in graph.call_edges
    assert (
        "orderflow.service:OrderService.place_order",
        "orderflow.inventory:InventoryStore.reserve",
        "self_attr_method",
    ) in graph.call_edges

    impact = compute_change_impact(graph, {"src/orderflow/pricing.py": {10}})
    assert "orderflow.pricing:compute_tier_discount_pct" in impact.directly_changed_symbols
    assert "orderflow.service:OrderService.place_order" in impact.affected_symbols
    assert "tests/test_pricing.py" in impact.affected_tests
    assert "tests/conftest.py" in impact.affected_tests

    inv_impact = compute_change_impact(graph, {"src/orderflow/inventory.py": {23}})
    assert "orderflow.inventory:InventoryStore.reserve" in inv_impact.directly_changed_symbols
    assert "orderflow.service:OrderService.place_order" in inv_impact.affected_symbols
    assert "tests/test_inventory.py" in inv_impact.affected_tests


def test_incremental_cache_hit_invalidation_corruption_and_symlinks(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_py = outside / "secret.py"
    secret_py.write_text("SECRET = 'top'\n", encoding="utf-8")

    (proj / "a.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    (proj / "b.py").write_text("def g(y):\n    return y * 2\n", encoding="utf-8")
    os.symlink(secret_py, proj / "escape_link.py")

    # Cold run
    s_cold = discover_project_incremental(str(proj))
    s_full = discover_project(str(proj))
    assert s_cold.fingerprint == s_full.fingerprint
    assert [f.rel_path for f in s_cold.files] == ["a.py", "b.py"]

    # Warm run: ast.parse must NOT be called when SHA-256 & schema match!
    parse_calls = 0
    real_parse = ast.parse

    def _counting_parse(*args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", _counting_parse)
    s_warm = discover_project_incremental(str(proj))
    assert parse_calls == 0
    assert s_warm.fingerprint == s_cold.fingerprint

    # Modify a.py -> only a.py re-parsed
    (proj / "a.py").write_text("def f(x):\n    return x + 2\n", encoding="utf-8")
    s_mod = discover_project_incremental(str(proj))
    assert parse_calls == 1
    assert s_mod.fingerprint != s_cold.fingerprint

    # Corrupt JSON cache -> gracefully ignored & recomputed
    cache_file = proj / ".tracelens" / "cache" / "source_index.json"
    cache_file.write_text("{corrupt json!!!", encoding="utf-8")
    assert load_source_cache(str(proj)) == {}
    s_rec = discover_project_incremental(str(proj))
    assert s_rec.fingerprint == s_mod.fingerprint

    # Schema mismatch -> gracefully ignored & recomputed
    cache_file.write_text(json.dumps({"schema_version": "0.0.1", "entries": {"a.py": {}}}), encoding="utf-8")
    assert load_source_cache(str(proj)) == {}
    parse_calls = 0
    s_schema = discover_project_incremental(str(proj))
    assert parse_calls == 2
    assert s_schema.fingerprint == s_mod.fingerprint

    # Symlink cache escape -> save_source_cache rejects
    cache_file.unlink()
    os.symlink(outside / "hijack.json", cache_file)
    with pytest.raises(ValueError, match="escapes project root"):
        save_source_cache(str(proj), {"a.py": {"sha256": "x", "schema_version": SCHEMA_VERSION, "spans": []}})


def test_git_scope_renames_metadata_raw_diff_and_security(tmp_path):
    _init_git_repo(tmp_path)
    old_f = tmp_path / "old_mod.py"
    old_f.write_text("def calc(x):\n    return x + 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "old_mod.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "initial commit"], check=True, capture_output=True)

    subprocess.run(["git", "-C", str(tmp_path), "mv", "old_mod.py", "new_mod.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "rename module"], check=True, capture_output=True)

    renames = changed_renames(str(tmp_path), base="HEAD~1", head="HEAD")
    assert renames == {"old_mod.py": "new_mod.py"}

    lines_with_renames = changed_lines(str(tmp_path), base="HEAD~1", head="HEAD", detect_renames=True)
    assert "new_mod.py" in lines_with_renames

    raw = get_raw_diff(str(tmp_path), base="HEAD~1", head="HEAD")
    assert parse_diff_renames(raw) == {"old_mod.py": "new_mod.py"}

    meta = get_commit_metadata(str(tmp_path), "HEAD")
    assert meta["subject"] == "rename module"
    assert meta["author_name"] == "Tester"
    assert len(meta["sha"]) == 40
    assert len(meta["parents"]) == 1

    assert get_file_at_revision(str(tmp_path), "HEAD", "new_mod.py") is not None

    # Security checks: invalid refs & path traversal
    for bad_ref in ("--upload-pack=evil", "HEAD\x00x", "HEAD..HEAD~1", "main branch"):
        with pytest.raises(RuntimeError, match="Invalid git ref"):
            changed_lines(str(tmp_path), base=bad_ref)
        with pytest.raises(RuntimeError, match="Invalid git ref"):
            get_file_at_revision(str(tmp_path), bad_ref, "new_mod.py")
        with pytest.raises(RuntimeError, match="Invalid git ref"):
            get_commit_metadata(str(tmp_path), bad_ref)
        with pytest.raises(RuntimeError, match="Invalid git ref"):
            get_raw_diff(str(tmp_path), bad_ref)

    with pytest.raises(ValueError, match="Invalid relative path"):
        get_file_at_revision(str(tmp_path), "HEAD", "../../etc/passwd")
