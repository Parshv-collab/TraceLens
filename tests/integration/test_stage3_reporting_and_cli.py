"""Integration tests for Stage 3 HTML, PDF, SARIF, Capsule, Reproducer, and CLI integration."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.capsule.capsule import replay_capsule, verify_capsule
from tracelens.cli import main as cli_main
from tracelens.contracts import investigation_result_from_dict
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.sandbox import OsSandbox


def _git(repo: pathlib.Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def _extract_pdf_text(pdf_path: pathlib.Path) -> str:
    try:
        import pypdf  # type: ignore[import-not-found]
        reader = pypdf.PdfReader(str(pdf_path))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    except ImportError:
        import zlib
        raw = pdf_path.read_bytes()
        chunks: list[str] = []
        pos = 0
        while (idx := raw.find(b"stream", pos)) != -1:
            end = raw.find(b"endstream", idx)
            if end == -1:
                break
            body = raw[idx + 6 : end].strip(b"\r\n")
            try:
                chunks.append(zlib.decompress(body).decode("latin-1", errors="ignore"))
            except zlib.error:
                pass
            pos = end + 9
        return "\n".join(chunks)


def test_stage3_cli_reports_reproducer_and_capsule_end_to_end(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI investigate emits HTML, PDF, SARIF, JSON, Reproducers, and Capsule with Stage 3 propagation."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@tracelens.dev")
    _git(repo, "config", "user.name", "TraceLens Test")

    (repo / "pricing.py").write_text("def discount(price):\n    return price // 5 if price >= 100 else 0\n")
    (repo / "cart.py").write_text(
        "from pricing import discount\n"
        "def subtotal(item_price):\n    return item_price - discount(item_price)\n"
        "def absorbed_quote(price):\n    d = discount(price)\n    return 50 if d >= 0 else 0\n"
    )
    (repo / "api.py").write_text(
        "from cart import subtotal\n__all__ = ['quote_endpoint']\n"
        "def quote_endpoint(order_price):\n    return subtotal(order_price)\n"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")

    (repo / "pricing.py").write_text("def discount(price):\n    return price // 5 if price > 100 else 0\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    html_p = out_dir / "report.html"
    pdf_p = out_dir / "report.pdf"
    sarif_p = out_dir / "report.sarif"
    json_p = out_dir / "report.json"
    cap_p = out_dir / "report.tlcapsule.json"

    rc = cli_main([
        "investigate", str(repo), "--base", "HEAD~1", "--head", "HEAD",
        "--sandboxed-propagation",
        "--html", str(html_p), "--pdf", str(pdf_p), "--sarif", str(sarif_p),
        "--out-json", str(json_p), "--export-capsule", str(cap_p),
    ])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Root-Cause Groups" in stdout
    assert "pricing:discount" in stdout
    assert "cart:subtotal" in stdout

    # HTML surface
    html_txt = html_p.read_text(encoding="utf-8")
    assert "Root-Cause Groups &amp; Causal Propagation" in html_txt
    assert "Regression status:" in html_txt
    assert "cart:subtotal" in html_txt and "api:quote_endpoint" in html_txt
    assert "not universal unaffectedness" in html_txt

    # PDF surface
    assert pdf_p.read_bytes().startswith(b"%PDF-")
    pdf_txt = _extract_pdf_text(pdf_p)
    assert "Root-Cause Groups" in pdf_txt
    assert "pricing:discount" in pdf_txt
    assert "cart:subtotal" in pdf_txt
    assert "80 -> 100" in pdf_txt

    # SARIF surface
    sarif_obj = json.loads(sarif_p.read_text(encoding="utf-8"))
    rule_ids = {r["id"] for r in sarif_obj["runs"][0]["tool"]["driver"]["rules"]}
    assert {"RCG", "PROP"}.issubset(rule_ids)
    results_by_rule = {res["ruleId"]: res for res in sarif_obj["runs"][0]["results"]}
    assert "RCG" in results_by_rule and "regressionClassification" in results_by_rule["RCG"]["properties"]
    assert "PROP" in results_by_rule and "propagationStatus" in results_by_rule["PROP"]["properties"]

    # JSON & Reproducer surface
    inv_obj = json.loads(json_p.read_text(encoding="utf-8"))
    assert len(inv_obj["root_cause_groups"]) == 1
    assert inv_obj["reproducers"]
    assert any(pc["caller_symbol"] == "cart:subtotal" for pc in inv_obj["reproducers"][0]["propagated_callers"])

    # Capsule integrity & replay retention
    ver = verify_capsule(str(cap_p))
    assert ver["integrity_ok"] is True
    assert len(ver["capsule"]["root_cause_groups"]) == 1
    assert len(ver["capsule"]["propagation_reports"]) >= 1
    rep = replay_capsule(str(cap_p), authorize_exec=False)
    assert rep["root_cause_groups_count"] == 1


def test_legacy_orderflow_v2_renders_all_reports_cleanly(tmp_path: pathlib.Path) -> None:
    """Legacy pre-Stage-3 artifacts render cleanly through HTML, PDF, and SARIF without Stage 3 fields."""
    v2_sample = pathlib.Path("docs/validation/artifacts_v2/orderflow_v2.json")
    raw = json.loads(v2_sample.read_text(encoding="utf-8"))
    inv = investigation_result_from_dict(raw)
    assert inv.root_cause_groups == ()
    assert inv.propagation_reports == ()

    html_out = render_html_report(inv.correlated_report, investigation=inv)
    assert "TraceLens" in html_out
    assert "Root-Cause Groups &amp; Causal Propagation" not in html_out

    pdf_path = tmp_path / "legacy_v2.pdf"
    render_pdf_report(inv.correlated_report, str(pdf_path), investigation=inv)
    assert pdf_path.read_bytes().startswith(b"%PDF-")

    sarif_obj = render_sarif(inv.correlated_report, investigation=inv)
    assert sarif_obj["version"] == "2.1.0"
