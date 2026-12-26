"""Unit and subsystem tests for Department C — Runtime Intelligence."""

from __future__ import annotations

import json
import pathlib

import pytest

from tracelens.contracts import ExecutionRecord
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.domain_miner import (
    mine_domain_assumptions,
    mine_domain_observations,
    mine_project_domains,
)
from tracelens.runtime.history import execution_record_from_dict, load_runs, save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import ResourceLimits
from tracelens.source.discovery import discover_project


def test_multithreaded_per_thread_call_stacks_uncorrupted(tmp_path):
    """Per-thread call stacks must prevent cross-thread caller->callee edge corruption."""
    (tmp_path / "mt.py").write_text(
        "import threading, time\n"
        "\n"
        "barrier = threading.Barrier(2)\n"
        "\n"
        "def leaf_a(x):\n"
        "    return x + 1\n"
        "\n"
        "def leaf_b(x):\n"
        "    return x * 2\n"
        "\n"
        "def worker_a():\n"
        "    barrier.wait()\n"
        "    time.sleep(0.01)\n"
        "    return leaf_a(10)\n"
        "\n"
        "def worker_b():\n"
        "    barrier.wait()\n"
        "    return leaf_b(20)\n"
        "\n"
        "def main():\n"
        "    t1 = threading.Thread(target=worker_a)\n"
        "    t2 = threading.Thread(target=worker_b)\n"
        "    t1.start()\n"
        "    t2.start()\n"
        "    t1.join()\n"
        "    t2.join()\n"
        "\n"
        "main()\n",
        encoding="utf-8",
    )

    rec = run_traced(str(tmp_path), entry="mt.py", trace_threads=True)
    assert rec.complete is True
    assert rec.threads_observed >= 3
    assert "multi_thread_interleaving_possible" in rec.missing_event_reasons

    edges = set(rec.call_edges)
    assert (("mt.py", "worker_a"), ("mt.py", "leaf_a")) in edges
    assert (("mt.py", "worker_b"), ("mt.py", "leaf_b")) in edges
    # Crucially, worker_a must never be recorded as calling leaf_b (or vice versa)
    assert (("mt.py", "worker_a"), ("mt.py", "leaf_b")) not in edges
    assert (("mt.py", "worker_b"), ("mt.py", "leaf_a")) not in edges


def test_trace_lines_state_transitions_and_nested_secret_redaction(tmp_path):
    """trace_lines=True captures bounded state_transitions and scrubs nested secrets."""
    (tmp_path / "states.py").write_text(
        "class SideEffectObj:\n"
        "    def __repr__(self):\n"
        "        raise RuntimeError('must not execute repr')\n"
        "\n"
        "def pipeline(n):\n"
        "    total = 0\n"
        "    for i in range(n):\n"
        "        total = total + i\n"
        "    password = 'super-secret-password'\n"
        "    config = {\n"
        "        'api_key': 'sk-1234567890abcdefghijklmn',\n"
        "        'nested': ['ok', 'ghp_1234567890abcdefghijklmnop'],\n"
        "        'count': total,\n"
        "    }\n"
        "    custom = SideEffectObj()\n"
        "    return config['count']\n"
        "\n"
        "print(pipeline(4))\n",
        encoding="utf-8",
    )

    rec = run_traced(
        str(tmp_path),
        entry="states.py",
        trace_lines=True,
        max_transitions_per_fn=20,
    )
    assert rec.complete is True
    assert "line_tracing_disabled" not in rec.missing_event_reasons
    assert "c_extension_frames_untraced" in rec.missing_event_reasons
    assert rec.duration_ms is not None and rec.duration_ms >= 0.0
    assert rec.peak_memory_kb is not None and rec.peak_memory_kb >= 0

    assert len(rec.state_transitions) > 0
    # 'password' variable must be completely omitted
    assert all(tr["var"] != "password" for tr in rec.state_transitions)
    # 'total' trajectory should appear
    total_vals = [tr["new"] for tr in rec.state_transitions if tr["func"] == "pipeline" and tr["var"] == "total"]
    assert 0 in total_vals and 6 in total_vals

    # Nested secrets in state_transitions and var_snapshots must be scrubbed
    config_trs = [tr for tr in rec.state_transitions if tr["var"] == "config"]
    assert config_trs
    for tr in config_trs:
        new_cfg = tr["new"]
        assert new_cfg["api_key"] == "[REDACTED]"
        assert "[REDACTED]" in new_cfg["nested"][1]
        assert "sk-1234567890" not in json.dumps(new_cfg)
        assert "ghp_1234567890" not in json.dumps(new_cfg)

    for snap in rec.var_snapshots:
        assert "password" not in snap["vars"]
        if "config" in snap["vars"]:
            assert "sk-1234567890" not in snap["vars"]["config"]
            assert "ghp_1234567890" not in snap["vars"]["config"]
            assert "[REDACTED]" in snap["vars"]["config"]


def test_max_transitions_per_fn_and_event_cap_truncation(tmp_path):
    """Low max_events sets truncated=True and records event_cap_reached_truncated."""
    (tmp_path / "loop.py").write_text(
        "def step(i):\n"
        "    return i + 1\n"
        "\n"
        "def run():\n"
        "    acc = 0\n"
        "    for i in range(40):\n"
        "        acc += step(i)\n"
        "    return acc\n"
        "\n"
        "run()\n",
        encoding="utf-8",
    )

    rec = run_traced(
        str(tmp_path),
        entry="loop.py",
        limits=ResourceLimits(max_events=5),
        trace_lines=True,
        max_transitions_per_fn=3,
    )
    assert rec.complete is True
    assert rec.truncated is True
    assert "event_cap_reached_truncated" in rec.missing_event_reasons
    assert len(rec.state_transitions) <= 5


def test_dynamic_code_output_cap_and_timeout_reasons(tmp_path):
    """Dynamic eval/exec code and output cap / timeouts surface honest missing_event_reasons."""
    (tmp_path / "dyn.py").write_text(
        "def run():\n"
        "    ns = {}\n"
        "    exec('def dyn_fn(x):\\n    return x + 1\\nval = dyn_fn(3)', ns)\n"
        "    print('A' * 500)\n"
        "    return ns['val']\n"
        "\n"
        "run()\n",
        encoding="utf-8",
    )

    rec = run_traced(
        str(tmp_path),
        entry="dyn.py",
        limits=ResourceLimits(max_output_bytes=100),
    )
    assert rec.complete is True
    assert "dynamic_code_frames_skipped" in rec.missing_event_reasons
    assert "output_cap_reached_truncated" in rec.missing_event_reasons

    (tmp_path / "hang.py").write_text(
        "import time\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )
    rec_to = run_traced(
        str(tmp_path),
        entry="hang.py",
        limits=ResourceLimits(timeout_s=0.3),
    )
    assert rec_to.timed_out is True
    assert rec_to.complete is False
    assert "timed_out" in rec_to.missing_event_reasons


def test_tracer_path_traversal_and_symlink_escape_rejected(tmp_path):
    """safe_resolve_under rejects entry or project_dir escaping root."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    outside = tmp_path / "secret.py"
    outside.write_text("print('escaped')\n", encoding="utf-8")
    link = proj / "escape.py"
    link.symlink_to(outside)

    with pytest.raises(ValueError, match="escapes project root"):
        run_traced(str(proj), entry="../secret.py")

    with pytest.raises(ValueError, match="escapes project root"):
        run_traced(str(proj), entry="escape.py")

    with pytest.raises(ValueError, match="escapes project root"):
        run_traced(str(outside), repo_root=str(proj))


def test_domain_miner_extended_types_containers_bounds_and_exceptions(tmp_path):
    """Domain miner handles str, list_int, tuple_int, dict_str_int, set_int, bounds, and exceptions."""
    (tmp_path / "types_app.py").write_text(
        "def process(label, nums, coords, counts, tags, opt):\n"
        "    if opt is not None and opt < 0:\n"
        "        try:\n"
        "            raise ValueError('bad opt')\n"
        "        except ValueError:\n"
        "            pass\n"
        "    return len(label) + len(nums) + len(coords) + len(counts) + len(tags)\n"
        "\n"
        "process('abc', [1, 2, 3], (4, 5), {'a': 10}, {7, 8}, 1)\n"
        "process('abcdef', [], (), {}, set(), None)\n"
        "process('hi', [9], (1,), {'b': 2}, {3}, -5)\n",
        encoding="utf-8",
    )

    cs = discover_project(str(tmp_path))
    rec = run_traced(str(tmp_path), entry="types_app.py", fingerprint=cs.fingerprint)
    save_run(str(tmp_path), cs, rec)

    mined = mine_project_domains(str(tmp_path), margin=2, include_bounds=True)
    dom = mined["types_app.py:process"]
    assert dom.var_types["label"] == "str"
    assert dom.var_types["nums"] == "list_int"
    assert dom.var_types["coords"] == "tuple_int"
    assert dom.var_types["counts"] == "dict_str_int"
    assert dom.var_types["tags"] == "set_int"
    assert dom.var_types["opt"] == "int_or_none"
    assert dom.allow_str_container is True
    assert dom.modelled_domain == "extended_str_container"
    assert dom.int_bounds == (-7, 3)
    assert dom.str_max_len >= 8
    assert dom.container_max_len >= 5

    obs = mine_domain_observations(load_runs(str(tmp_path)), margin=2, include_bounds=True)
    assert "ValueError" in obs["types_app.py:process"]["observed_exceptions"]
    assert obs["types_app.py:process"]["str_len_bounds"] == (2, 6)
    assert obs["types_app.py:process"]["container_len_bounds"] == (0, 3)


def test_compare_runs_metrics_transitions_structural_diff_and_caveats(tmp_path):
    """compare_runs reports timing/memory deltas, thread counts, state transitions, structural_diff, and caveats."""
    app = tmp_path / "app.py"
    app.write_text(
        "def calc(x):\n"
        "    v = x + 1\n"
        "    return v\n"
        "print(calc(5))\n",
        encoding="utf-8",
    )
    s1 = discover_project(str(tmp_path))
    r1 = run_traced(str(tmp_path), entry="app.py", fingerprint=s1.fingerprint, trace_lines=True)
    run1 = save_run(str(tmp_path), s1, r1)

    app.write_text(
        "def calc(x):\n"
        "    v = x + 2\n"
        "    return v\n"
        "print(calc(5))\n",
        encoding="utf-8",
    )
    s2 = discover_project(str(tmp_path))
    r2 = run_traced(str(tmp_path), entry="app.py", fingerprint=s2.fingerprint, trace_lines=True)
    run2 = save_run(str(tmp_path), s2, r2)

    ext_diff = {
        "edits": [
            {
                "file_new": "app.py",
                "lineno_new": 2,
                "symbol_new": "calc",
                "edit_kind": "body_modified",
                "detail": "x + 1 -> x + 2",
            }
        ]
    }
    cmp_res = compare_runs(run1, run2, structural_diff=ext_diff)
    assert "Semantic change" in cmp_res["labels"]
    assert "Behavioural difference" in cmp_res["labels"]
    assert "Execution trace difference" in cmp_res["labels"]
    assert cmp_res["performance_delta"]["duration_delta_ms"] is not None
    assert cmp_res["performance_delta"]["peak_memory_delta_kb"] is not None
    assert cmp_res["threads_observed"] == {"previous": 1, "current": 1}
    assert any("app.py:calc.v" in msg for msg in cmp_res["state_transition_diffs"])
    assert any("x + 1 -> x + 2" in msg for msg in cmp_res["sections"]["change"])

    ovg = cmp_res["observed_vs_guaranteed"]
    assert ovg["claim_scope"] == "observed_executions_only"
    assert ovg["guarantees_program_equivalence"] is False
    assert ovg["isolation_claim"] == "isolation_only_not_security_sandbox"
    assert len(ovg["caveats"]) >= 2


def test_history_loads_v1_and_v2_payloads_backward_compatibly(tmp_path):
    """history.py loads both legacy v1 ExecutionRecord JSON and v2 payloads without error."""
    runs_dir = tmp_path / ".tracelens" / "runs"
    runs_dir.mkdir(parents=True)

    # Legacy v1 run JSON (no duration_ms, peak_memory_kb, threads_observed, etc.)
    v1_payload = {
        "id": "run-0001",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "fingerprint": "abc123",
        "structure": {"repo_root": str(tmp_path), "fingerprint": "abc123", "files": []},
        "runtime": {
            "run_id": "run-0001",
            "timestamp_utc": "2026-01-01T00:00:00+00:00",
            "entry": "main.py",
            "mode": "non_interactive",
            "fingerprint": "abc123",
            "exit_status": 0,
            "complete": True,
            "truncated": False,
            "timed_out": False,
            "interrupted": False,
            "stdout_sha256": "deadbeef",
            "stderr_sha256": "cafebabe",
            "inputs": {"args": [], "python": "3.14.4", "env_hashes": {}},
            "functions_executed": [["main.py", "f"]],
            "call_edges": [[["main.py", "<module>"], ["main.py", "f"]]],
            "var_snapshots": [{"file": "main.py", "func": "f", "vars": {"x": "42"}}],
            "exceptions": [],
            "provenance": None,
            "corrupt": False,
            "schema_version": "1.0.0",
        },
    }
    (runs_dir / "run-0001.json").write_text(json.dumps(v1_payload), encoding="utf-8")

    # Corrupt file
    (runs_dir / "run-0002.json").write_text("{not valid json", encoding="utf-8")

    loaded = load_runs(str(tmp_path))
    assert len(loaded) == 2
    assert loaded[0]["id"] == "run-0001"
    assert loaded[0]["runtime"]["threads_observed"] == 1
    assert loaded[0]["runtime"]["missing_event_reasons"] == []
    assert loaded[0]["runtime"]["state_transitions"] == []
    assert loaded[0]["runtime"]["type_observations"] == {}

    rec = execution_record_from_dict(loaded[0]["runtime"])
    assert isinstance(rec, ExecutionRecord)
    assert rec.run_id == "run-0001"
    assert rec.threads_observed == 1
    assert rec.duration_ms is None

    assert loaded[1]["corrupt"] is True
    assert loaded[1]["runtime"]["complete"] is False

    # Domain mining & comparison on v1 run also work cleanly
    mined = mine_domain_assumptions([loaded[0]])
    assert mined["main.py:f"].var_types["x"] == "int"
    cmp_v1_corrupt = compare_runs(loaded[0], loaded[1])
    assert cmp_v1_corrupt["labels"] == ["Insufficient evidence"]
