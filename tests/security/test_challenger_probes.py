"""Adversarial Gate 2 challenger probes and permanent regression tests."""

from __future__ import annotations

import http.client
import json
import math
import os
import pathlib
import shutil
import subprocess
import threading
import time

import pytest

from tracelens.capsule.capsule import export_capsule, replay_capsule, verify_capsule
from tracelens.contracts import (
    ExecutionRecord,
    InvestigationResult,
    MutantStatus,
    MutationResult,
    MutationSite,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation.correlator import build_correlated_report
from tracelens.correlation.integrity import verify_evidence_integrity
from tracelens.dependencies.analyzer import analyze_dependencies
from tracelens.drift.monitor import (
    capture_drift_baseline,
    detect_behavioural_drift,
    load_drift_baseline,
)
from tracelens.flakiness.analyzer import analyze_flakiness
from tracelens.integrations.pr_analyzer import (
    _sanitize_markdown_text,
    analyze_pr,
    render_pr_markdown,
)
from tracelens.intent.loader import load_intent_contract
from tracelens.investigate import _resolve_output_path as inv_resolve_output_path
from tracelens.investigate import run_investigation
from tracelens.security import ExecutionPolicy
from tracelens.server import create_server, parse_terminal_command
from tracelens.service import _resolve_output_path as svc_resolve_output_path


def _http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes | None = None,
) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


def _init_git_repo(repo_dir: pathlib.Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "challenger@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Challenger"], cwd=repo_dir, check=True)


# ---------------------------------------------------------------------------
# Stage 1: Capsule, Intent, and Correlation Integrity Probes
# ---------------------------------------------------------------------------


def test_capsule_rejects_escaping_parent_dir_symlink_in_all_entrypoints(tmp_path: pathlib.Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sub = tmp_path / "sub"
    sub.mkdir()
    parent_link = sub / "escaped_dir"
    os.symlink(str(outside), str(parent_link))

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    inv = run_investigation(str(proj), read_only=True)

    with pytest.raises(ValueError, match="symlink"):
        export_capsule(inv, str(parent_link / "direct.tlcapsule.json"))

    # Regression: run_investigation(export_capsule_path=...) must also reject escaping parent-dir symlinks.
    with pytest.raises(ValueError, match="symlink"):
        run_investigation(str(proj), read_only=True, export_capsule_path=str(parent_link / "via_inv.tlcapsule.json"))
    assert not (outside / "via_inv.tlcapsule.json").exists()

    valid_cap = tmp_path / "valid.tlcapsule.json"
    export_capsule(inv, str(valid_cap))
    shutil.copy(valid_cap, outside / "copied.tlcapsule.json")
    with pytest.raises(ValueError, match="symlink"):
        replay_capsule(str(parent_link / "copied.tlcapsule.json"))


def test_capsule_async_function_def_and_tampered_capsule_id(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    base_inv = run_investigation(str(proj), read_only=True)

    async_verdict = SemanticVerdict(
        expr_old="async def f(x):\n    return x + 1",
        expr_new="async def f(x):\n    return x + 2",
        status=VerdictStatus.DIFFERENT,
        reason="async diff",
        verified_witness={"x": 1},
        replay_outcome=ReplayOutcome(inputs={"x": 1}, diverged=True),
    )
    async_inv = InvestigationResult(
        investigation_id="INV-ASYNC01",
        report_sha256=base_inv.report_sha256,
        provenance=base_inv.provenance,
        correlated_report=base_inv.correlated_report,
        semantic_verdicts=(async_verdict,),
    )
    async_cap = tmp_path / "async.tlcapsule.json"
    export_capsule(async_inv, str(async_cap))
    rep = replay_capsule(str(async_cap))
    assert rep["witnesses_replayed"] == 1
    assert rep["all_witnesses_confirmed"] is False
    assert "AsyncFunctionDef" in rep["witness_checks"][0]["reason"]

    # Tampered capsule_id must fail integrity_ok and raise on replay.
    raw = json.loads(async_cap.read_text(encoding="utf-8"))
    raw["capsule_id"] = "CAP-000000000000"
    tampered = tmp_path / "tampered.tlcapsule.json"
    tampered.write_text(json.dumps(raw), encoding="utf-8")
    ver = verify_capsule(str(tampered))
    assert ver["integrity_ok"] is False
    with pytest.raises(ValueError, match="integrity"):
        replay_capsule(str(tampered))


def test_intent_loader_malformed_paths_and_markdown(tmp_path: pathlib.Path) -> None:
    for bad in ("", "   ", "bad\x00path.json", "bad\npath.json"):
        with pytest.raises(ValueError):
            load_intent_contract(bad)

    bad_md = tmp_path / "bad.md"
    bad_md.write_text("# Contract\n```json\n{bad\n```\n```json\n{\"foo\": 1}\n```\n", encoding="utf-8")
    with pytest.raises(ValueError, match="intent contract"):
        load_intent_contract(str(bad_md))

    multi_md = tmp_path / "multi.md"
    multi_md.write_text(
        "# Contract\n```json\n{not valid\n```\n```json\n{\"requirements\": [{\"req_id\": \"R-1\"}]}\n```\n",
        encoding="utf-8",
    )
    contract = load_intent_contract(str(multi_md))
    assert len(contract.requirements) == 1
    assert contract.requirements[0].req_id == "R-1"


def test_correlator_mutation_secret_redaction_preserves_evidence_integrity(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    secret_mut = MutationResult(
        site=MutationSite(
            file="app.py",
            idx=0,
            kind="const",
            arg=None,
            lineno=2,
            end_lineno=2,
            orig_src="token = 'abc'",
        ),
        mut_src_segment="token = 'sk-1234567890abcdef123456'",
        status=MutantStatus.SURVIVED,
        attributed_tests=(),
        duration_ms=1.0,
        detail="survived",
        evidence_id=None,
    )
    report = build_correlated_report(str(proj), mutation_results=[secret_mut])
    ic = verify_evidence_integrity(report)
    assert ic.valid is True, f"Integrity check failed after redaction: {ic.issues}"
    assert report.summary_metrics["integrity_check"]["valid"] is True


# ---------------------------------------------------------------------------
# Stage 2 & 3: Flakiness, Drift, Dependencies, PR Analyzer Probes
# ---------------------------------------------------------------------------


def test_flakiness_boundaries_and_execution_gate(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "flaky_proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    for bad_runs in (0, 21):
        with pytest.raises(ValueError, match="runs"):
            analyze_flakiness(str(proj), runs=bad_runs, static_only=True)

    for bad_filter in ("-k foo", "--help", "test_ok; id", "test_ok\x00"):
        with pytest.raises(ValueError):
            analyze_flakiness(str(proj), runs=2, static_only=True, test_filter=bad_filter)

    with pytest.raises(ValueError, match="allow_execution"):
        analyze_flakiness(str(proj), runs=2, static_only=False, policy=ExecutionPolicy(allow_execution=False))


def test_drift_tamper_detection_and_sample_size_threshold(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "drift_proj"
    proj.mkdir()

    def mk(rid: str, dur: float) -> ExecutionRecord:
        return ExecutionRecord(
            run_id=rid,
            timestamp_utc="2026-12-27T00:00:00Z",
            entry="app.py",
            mode="exec",
            fingerprint="fp1",
            exit_status=0,
            complete=True,
            truncated=False,
            timed_out=False,
            interrupted=False,
            stdout_sha256="0" * 64,
            stderr_sha256="0" * 64,
            inputs={},
            duration_ms=dur,
            peak_memory_kb=100,
        )

    runs2 = [mk("r1", 10.0), mk("r2", 12.0)]
    runs3 = [*runs2, mk("r3", 14.0)]

    b2 = capture_drift_baseline(str(proj), label="n2", runs=runs2)
    b3 = capture_drift_baseline(str(proj), label="n3", runs=runs3)
    assert b2["duration_ms"]["threshold_3sigma"] is None
    assert b3["duration_ms"]["threshold_3sigma"] is not None

    rep2 = detect_behavioural_drift(str(proj), baseline_label="n2", runs=runs2)
    assert any("small_sample_size" in c for c in rep2.caveats)

    b2_path = proj / ".tracelens" / "baselines" / "n2.json"
    tampered = json.loads(b2_path.read_text(encoding="utf-8"))
    tampered["run_count"] = 42
    b2_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        load_drift_baseline(str(proj), label="n2")


def test_dependencies_cyclic_includes_and_malicious_setup_py_not_executed(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "dep_proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("-r requirements-b.txt\nrequests>=2.0\n", encoding="utf-8")
    (proj / "requirements-b.txt").write_text("-r requirements.txt\npytest>=7.0\n", encoding="utf-8")
    pwn_marker = tmp_path / "setup_executed.marker"
    (proj / "setup.py").write_text(
        f"from setuptools import setup\n"
        f"open({str(pwn_marker)!r}, 'w').write('executed')\n"
        f"setup(name='demo', install_requires=['click>=8.0'])\n",
        encoding="utf-8",
    )
    rep = analyze_dependencies(str(proj))
    assert not pwn_marker.exists()
    names = {d.name for d in rep.dependencies}
    assert {"requests", "pytest", "click"}.issubset(names)
    assert any("Cycle detected" in lim for lim in rep.limitations)


def test_pr_analyzer_sanitizes_xss_and_external_images(tmp_path: pathlib.Path) -> None:
    assert "<img" not in _sanitize_markdown_text("<img src=x onerror=alert(1)>")
    assert "https://evil.test" not in _sanitize_markdown_text("![](https://evil.test/x.png)")

    repo = tmp_path / "pr_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "mod.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    (repo / "mod.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "upd"], cwd=repo, check=True)

    intent_path = tmp_path / "intent.json"
    intent_path.write_text(
        json.dumps(
            {
                "contract_id": "C-XSS",
                "requirements": [
                    {
                        "req_id": "R1",
                        "target_file": "mod.py",
                        "target_symbol": "f",
                        "expected_change": True,
                        "description": "<img src=x onerror=alert(1)> ![](https://evil.test/x.png)",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    res = analyze_pr(str(repo), base_rev="HEAD~1", head_rev="HEAD", intent_path=str(intent_path))
    md = render_pr_markdown(res)
    assert "<img" not in md
    assert "https://evil.test" not in md
    assert "&lt;img" in md
    assert "[image stripped" in md


# ---------------------------------------------------------------------------
# Stage 4: Server, Terminal, Settings, Capsule Export, & SQLite Stress Probes
# ---------------------------------------------------------------------------


def test_terminal_exec_parsing_blocks_abbreviated_interactive_and_operators() -> None:
    toks = parse_terminal_command('check-expr "x > 0" "x >= 0" --json')
    assert toks == ["check-expr", "x > 0", "x >= 0", "--json"]

    with pytest.raises(ValueError):
        parse_terminal_command('check-expr "x > 0" "x >= 0"; id')

    with pytest.raises(ValueError):
        parse_terminal_command("record . --interactive")

    # Regression: argparse allow_abbrev=True interprets --inter as --interactive.
    with pytest.raises(ValueError, match="interactive"):
        parse_terminal_command("record . --inter")

    # Regression: argparse also interprets --i as --interactive on `record`.
    with pytest.raises(ValueError, match="interactive"):
        parse_terminal_command("record . --i")


def test_correlator_redacts_mutation_site_orig_src(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    secret = "sk-1234567890abcdef123456"
    secret_mut = MutationResult(
        site=MutationSite(
            file="app.py",
            idx=0,
            kind="const",
            arg=None,
            lineno=2,
            end_lineno=2,
            orig_src=f"api_key = {secret!r}",
        ),
        mut_src_segment='api_key = "safe"',
        status=MutantStatus.SURVIVED,
        attributed_tests=(),
        duration_ms=1.0,
        detail="survived",
    )
    report = build_correlated_report(str(proj), mutation_results=[secret_mut])
    serialized = json.dumps(report.to_dict())
    assert secret not in serialized
    assert verify_evidence_integrity(report).valid is True


def test_correlator_redacts_semantic_verdict_replay_outcome(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    secret = "sk-1234567890abcdef123456"
    sv = SemanticVerdict(
        expr_old="f(x)",
        expr_new="g(x)",
        status=VerdictStatus.DIFFERENT,
        reason="diff",
        verified_witness={"x": 1},
        replay_outcome=ReplayOutcome(
            inputs={"x": 1},
            old_value_repr=repr(secret),
            new_value_repr="'ok'",
            diverged=True,
        ),
    )
    report = build_correlated_report(str(proj), semantic_verdicts=[sv])
    serialized = json.dumps(report.to_dict())
    assert secret not in serialized
    assert verify_evidence_integrity(report).valid is True


def test_symlink_dotdot_escape_blocked_in_output_and_intent_paths(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside_deep = tmp_path / "outside" / "deep"
    outside_deep.mkdir(parents=True)
    outside_intent = tmp_path / "outside" / "secret_intent.json"
    outside_intent.write_text('{"requirements": []}', encoding="utf-8")

    sub = tmp_path / "sub"
    sub.mkdir()
    os.symlink(str(outside_deep), str(sub / "link"))

    tricky_out = str(sub / "link" / ".." / "escaped.json")
    with pytest.raises(ValueError, match="symlink"):
        inv_resolve_output_path(tricky_out)
    with pytest.raises(ValueError, match="symlink"):
        svc_resolve_output_path(tricky_out)

    # Regression: relative <nonexistent>/../<symlink>/file must also be rejected.
    monkeypatch.chdir(tmp_path)
    rel_tricky = "sub/nonexistent/../link/escaped.json"
    with pytest.raises(ValueError, match="symlink"):
        inv_resolve_output_path(rel_tricky)
    with pytest.raises(ValueError, match="symlink"):
        svc_resolve_output_path(rel_tricky)

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    inv = run_investigation(str(proj), read_only=True)
    with pytest.raises(ValueError, match="symlink"):
        export_capsule(inv, tricky_out)
    with pytest.raises(ValueError, match="symlink"):
        export_capsule(inv, rel_tricky)
    assert not (tmp_path / "outside" / "escaped.json").exists()

    tricky_intent = str(sub / "link" / ".." / "secret_intent.json")
    with pytest.raises(ValueError, match="symlink"):
        load_intent_contract(tricky_intent)


def test_server_http_security_boundaries(tmp_path: pathlib.Path) -> None:
    token = "challenger-bearer-token-0123456789"
    srv = create_server(host="127.0.0.1", port=0, db_path=str(tmp_path / "desk_sec.db"), token=token)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_port
    auth_headers = {
        "Host": f"127.0.0.1:{port}",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        st, _ = _http_req(port, "GET", "/api/health", {"Host": "evil.example"})
        assert st == 403
        st, _ = _http_req(port, "GET", "/api/health", {"Host": f"127.0.0.1:{port}", "Origin": "https://evil.example"})
        assert st == 403
        st, _ = _http_req(port, "GET", "/api/v1/overview", {"Host": f"127.0.0.1:{port}"})
        assert st == 401
        st, _ = _http_req(port, "GET", "/api/v1/overview", {"Host": f"127.0.0.1:{port}", "Authorization": "Bearer wrong"})
        assert st == 401
        st, _ = _http_req(port, "POST", "/api/v1/settings", {**auth_headers, "Content-Length": "-1"})
        assert st == 400
        st, _ = _http_req(port, "POST", "/api/v1/settings", {**auth_headers, "Content-Length": str(11 * 1024 * 1024)})
        assert st == 413
    finally:
        srv.shutdown()
        srv.server_close()


def test_server_settings_rejects_invalid_and_non_finite_monitor_interval_without_persisting(
    tmp_path: pathlib.Path,
) -> None:
    token = "challenger-bearer-token-0123456789"
    srv = create_server(host="127.0.0.1", port=0, db_path=str(tmp_path / "desk_set.db"), token=token)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_port
    auth_headers = {
        "Host": f"127.0.0.1:{port}",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        st, _ = _http_req(
            port,
            "PUT",
            "/api/v1/settings",
            auth_headers,
            b'{"monitor_interval_s": "not-a-number"}',
        )
        assert st == 400
        _, settings_body = _http_req(port, "GET", "/api/v1/settings", auth_headers)
        saved_settings = json.loads(settings_body)["settings"]
        assert saved_settings.get("monitor_interval_s") != "not-a-number"

        for bad_payload in (
            b'{"monitor_interval_s": NaN}',
            b'{"monitor_interval_s": "NaN"}',
            b'{"monitor_interval_s": "Infinity"}',
            b'{"monitor_interval_s": -5}',
        ):
            st_bad, _ = _http_req(port, "PUT", "/api/v1/settings", auth_headers, bad_payload)
            assert st_bad == 400, f"Expected 400 for {bad_payload!r}, got {st_bad}"
        assert math.isfinite(srv.monitor.interval_s) and srv.monitor.interval_s >= 1.0
    finally:
        srv.shutdown()
        srv.server_close()


def test_server_capsule_export_rejects_escaping_parent_dir_symlink(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    inv = run_investigation(str(proj), read_only=True)

    outside = tmp_path / "outside"
    outside.mkdir()
    sub = tmp_path / "sub"
    sub.mkdir()
    parent_link = sub / "escaped_dir"
    os.symlink(str(outside), str(parent_link))

    token = "challenger-bearer-token-0123456789"
    srv = create_server(host="127.0.0.1", port=0, db_path=str(tmp_path / "desk_cap.db"), token=token)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_port
    auth_headers = {
        "Host": f"127.0.0.1:{port}",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        srv.store.register_project(str(proj), name="proj")
        srv.store.save_investigation(inv.to_dict())
        st_cap, _ = _http_req(
            port,
            "POST",
            "/api/v1/capsule/export",
            auth_headers,
            json.dumps({"investigation_id": inv.investigation_id, "out": str(parent_link / "http_cap.json")}).encode("utf-8"),
        )
        assert st_cap == 400
        assert not (outside / "http_cap.json").exists()
    finally:
        srv.shutdown()
        srv.server_close()


def test_server_concurrent_sqlite_and_monitor_stress(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")

    token = "challenger-bearer-token-0123456789"
    srv = create_server(host="127.0.0.1", port=0, db_path=str(tmp_path / "desk_stress.db"), token=token)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_port
    auth_headers = {
        "Host": f"127.0.0.1:{port}",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        srv.store.register_project(str(proj), name="proj")
        srv.monitor.set_interval(1.0)
        srv.monitor.start()
        stress_errors: list[str] = []

        def writer(wid: int) -> None:
            try:
                for i in range(10):
                    srv.store.record_activity(
                        op_name="stress.test",
                        status="completed",
                        summary=f"w={wid} i={i}",
                        details={"w": wid, "i": i},
                    )
                    if i % 3 == 0:
                        (proj / f"s_{wid}_{i}.py").write_text(f"val = {i}\n", encoding="utf-8")
                        srv.monitor.poll_once()
            except Exception as exc:
                stress_errors.append(f"writer {wid}: {exc!r}")

        def reader(rid: int) -> None:
            try:
                for i in range(10):
                    code, _ = _http_req(port, "GET", "/api/v1/activities?limit=20", auth_headers)
                    if code != 200:
                        stress_errors.append(f"reader {rid} iter {i}: HTTP {code}")
            except Exception as exc:
                stress_errors.append(f"reader {rid}: {exc!r}")

        workers = [
            *[threading.Thread(target=writer, args=(w,)) for w in range(4)],
            *[threading.Thread(target=reader, args=(r,)) for r in range(4)],
        ]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=15)

        t0 = time.monotonic()
        srv.monitor.stop()
        assert time.monotonic() - t0 < 0.5
        assert stress_errors == []
    finally:
        srv.shutdown()
        srv.server_close()
