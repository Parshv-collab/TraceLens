"""Black-box unit and security tests for C2 Behavioural Drift Monitoring."""

from __future__ import annotations

import json
import os
import pathlib

import pytest

from tracelens.contracts import SCHEMA_VERSION, DriftAlert, DriftReport
from tracelens.drift import capture_drift_baseline, detect_behavioural_drift, load_drift_baseline


def _make_run(
    run_id: str,
    *,
    complete: bool = True,
    corrupt: bool = False,
    duration_ms: float = 20.0,
    peak_memory_kb: int = 1024,
    functions: list[list[str]] | None = None,
    exceptions: list[dict] | None = None,
    type_observations: dict[str, list[str]] | None = None,
    state_transitions: list[dict] | None = None,
    extra_secret: str | None = None,
) -> dict:
    rt = {
        "run_id": run_id,
        "timestamp_utc": "2026-12-26T00:00:00Z",
        "entry": "app.py",
        "mode": "script",
        "fingerprint": "fp1",
        "exit_status": 1 if exceptions else 0,
        "complete": complete,
        "truncated": False,
        "timed_out": False,
        "interrupted": False,
        "corrupt": corrupt,
        "duration_ms": duration_ms,
        "peak_memory_kb": peak_memory_kb,
        "functions_executed": functions if functions is not None else [["app.py", "main"], ["app.py", "helper"]],
        "exceptions": exceptions if exceptions is not None else [],
        "type_observations": type_observations if type_observations is not None else {"app.py:main.x": ["int"]},
        "state_transitions": state_transitions if state_transitions is not None else [{"func": "main", "var": "state", "val": "ok"}],
        "inputs": {"args": []},
        "var_snapshots": (
            [{"file": "app.py", "func": "main", "vars": {"token": extra_secret, "x": 1}}]
            if extra_secret
            else [{"file": "app.py", "func": "main", "vars": {"x": 1}}]
        ),
    }
    return {"id": run_id, "timestamp": rt["timestamp_utc"], "runtime": rt}


def test_c2_baseline_capture_load_redaction_and_tamper_detection(tmp_path):
    proj = tmp_path / "drift_proj"
    proj.mkdir()

    runs = [
        _make_run("run-0001", duration_ms=10.0, peak_memory_kb=1000, extra_secret="sk-SuperSecretToken123456"),
        _make_run("run-0002", duration_ms=12.0, peak_memory_kb=1100),
        _make_run("run-0003", duration_ms=11.0, peak_memory_kb=1050),
        _make_run("run-0004", complete=False, corrupt=True, duration_ms=9999.0),
    ]

    assert load_drift_baseline(str(proj), label="prod_v1") is None

    baseline = capture_drift_baseline(str(proj), label="prod_v1", runs=runs)
    baseline_file = proj / ".tracelens" / "baselines" / "prod_v1.json"
    assert baseline_file.is_file()
    raw_text = baseline_file.read_text(encoding="utf-8")
    assert "sk-SuperSecretToken123456" not in raw_text

    loaded = load_drift_baseline(str(proj), label="prod_v1")
    assert loaded is not None
    assert loaded == baseline

    # Tamper with saved baseline JSON -> load_drift_baseline & detect_behavioural_drift must raise ValueError
    tampered = json.loads(raw_text)
    if "summary" in tampered and isinstance(tampered["summary"], dict):
        tampered["summary"]["tampered"] = True
    else:
        tampered["tampered"] = True
    baseline_file.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(ValueError):
        load_drift_baseline(str(proj), label="prod_v1")
    with pytest.raises(ValueError):
        detect_behavioural_drift(str(proj), baseline_label="prod_v1", runs=runs)


@pytest.mark.parametrize(
    "bad_label",
    [
        "",
        "../escape",
        "a/b",
        "bad label",
        "bad\x00label",
        "bad;label",
        ".hidden",
    ],
)
def test_c2_invalid_baseline_labels_and_symlinks_rejected(tmp_path, bad_label):
    proj = tmp_path / "sec_drift"
    proj.mkdir()
    with pytest.raises(ValueError):
        capture_drift_baseline(str(proj), label=bad_label, runs=[_make_run("run-0001")])
    with pytest.raises(ValueError):
        load_drift_baseline(str(proj), label=bad_label)

    # Escaping symlink for baseline file must be rejected
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    bdir = proj / ".tracelens" / "baselines"
    bdir.mkdir(parents=True)
    os.symlink(outside, bdir / "link_lbl.json")
    with pytest.raises(ValueError):
        load_drift_baseline(str(proj), label="link_lbl")


def test_c2_detect_drift_signals_and_sample_size_guard(tmp_path):
    proj = tmp_path / "drift_eval"
    proj.mkdir()

    # 1. Missing baseline / insufficient complete runs -> regression_probability == 0.0 + caveat
    empty_rep = detect_behavioural_drift(str(proj), baseline_label="missing", runs=[])
    assert isinstance(empty_rep, DriftReport)
    assert empty_rep.schema_version == SCHEMA_VERSION
    assert empty_rep.regression_probability == 0.0
    assert empty_rep.caveats

    # 2. Small sample size (n=2 < 3) -> must emit explicit n < 3 statistical caveat
    small_base = [
        _make_run("run-0001", duration_ms=10.0, peak_memory_kb=1000),
        _make_run("run-0002", duration_ms=11.0, peak_memory_kb=1020),
    ]
    capture_drift_baseline(str(proj), label="small", runs=small_base)
    small_rep = detect_behavioural_drift(str(proj), baseline_label="small", runs=small_base)
    assert any("3" in c or "sample" in c.lower() or "statistical" in c.lower() for c in small_rep.caveats)

    # 3. Full baseline (n >= 3): verify stable runs vs drifted runs
    base_runs = [
        _make_run("run-0001", duration_ms=10.0, peak_memory_kb=1000),
        _make_run("run-0002", duration_ms=11.0, peak_memory_kb=1050),
        _make_run("run-0003", duration_ms=10.5, peak_memory_kb=1020),
    ]
    capture_drift_baseline(str(proj), label="default", runs=base_runs)

    stable_rep = detect_behavioural_drift(str(proj), baseline_label="default", window=3, runs=base_runs)
    assert stable_rep.regression_probability < 0.2
    assert stable_rep.runs_compared == 3

    drifted_runs = [
        _make_run(
            "run-0004",
            duration_ms=80.0,  # >= 2.0x baseline
            peak_memory_kb=3000,  # >= 1.5x baseline
            functions=[["app.py", "main"]],  # 'helper' skipped
            exceptions=[{"file": "app.py", "func": "main", "type": "ZeroDivisionError", "uncaught": True}],
            type_observations={"app.py:main.x": ["str"]},  # domain drift int -> str
            state_transitions=[{"func": "main", "var": "state", "val": "failed"}],
        ),
        _make_run(
            "run-0005",
            duration_ms=90.0,
            peak_memory_kb=3200,
            functions=[["app.py", "main"]],
            exceptions=[{"file": "app.py", "func": "main", "type": "ZeroDivisionError", "uncaught": True}],
            type_observations={"app.py:main.x": ["str"]},
            state_transitions=[{"func": "main", "var": "state", "val": "failed"}],
        ),
        _make_run(
            "run-0006",
            duration_ms=85.0,
            peak_memory_kb=3100,
            functions=[["app.py", "main"]],
            exceptions=[{"file": "app.py", "func": "main", "type": "ZeroDivisionError", "uncaught": True}],
            type_observations={"app.py:main.x": ["str"]},
            state_transitions=[{"func": "main", "var": "state", "val": "failed"}],
        ),
    ]
    drift_rep = detect_behavioural_drift(str(proj), baseline_label="default", window=3, runs=drifted_runs)
    assert 0.0 < drift_rep.regression_probability <= 1.0
    assert len(drift_rep.alerts) >= 3
    assert all(isinstance(a, DriftAlert) for a in drift_rep.alerts)
    alert_metrics = {a.metric for a in drift_rep.alerts}
    assert any("exception" in m for m in alert_metrics)
    assert any("duration" in m for m in alert_metrics)
    assert any("memory" in m for m in alert_metrics)

    # JSON serialization
    d = drift_rep.to_dict()
    assert json.loads(json.dumps(d)) == d
