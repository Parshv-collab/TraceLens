"""Black-box unit, security, CLI, and artifact tests for Stage 3 (C5 Developer Workflow Integration)."""

from __future__ import annotations

import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import urllib.request
import xml.etree.ElementTree as ET

import pytest

from tracelens.cli import main as cli_main
from tracelens.integrations import (
    PRAnalysisResult,
    analyze_pr,
    format_github_comment,
    format_gitlab_note,
    post_github_pr_comment,
    post_gitlab_mr_note,
    render_pr_markdown,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _init_git_repo(path: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _make_pr_repo(tmp_path: pathlib.Path, name: str = "pr_repo") -> tuple[pathlib.Path, str, str]:
    repo = tmp_path / name
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "tests").mkdir()

    (repo / "requirements.txt").write_text("packaging>=20.0\n", encoding="utf-8")
    (repo / "pricing.py").write_text(
        "import packaging\n\n"
        "def fee(amount):\n"
        "    if amount >= 100:\n"
        "        return 0\n"
        "    return 15\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pricing.py").write_text(
        "from pricing import fee\n\n"
        "def test_fee():\n"
        "    assert fee(50) == 15\n"
        "    assert fee(200) == 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "c1: base")

    (repo / "requirements.txt").write_text("packaging>=21.0\n", encoding="utf-8")
    (repo / "pricing.py").write_text(
        "import packaging\n\n"
        "def fee(amount):\n"
        "    if amount > 100:\n"
        "        return 0\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "c2: threshold change")
    return repo, c1, c2


def _check_yaml_basic(text: str) -> None:
    assert text.strip()
    assert "\t" not in text
    try:
        import yaml  # type: ignore[import-untyped]

        parsed = yaml.safe_load(text)
        assert isinstance(parsed, dict)
    except ImportError:
        # Structural check when PyYAML is not installed
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        assert any(":" in ln for ln in lines)


# =============================================================================
# 1. analyze_pr() & render_pr_markdown() safety
# =============================================================================


def test_c5_analyze_pr_and_render_markdown_redaction_and_xss_stripping(tmp_path):
    repo, c1, c2 = _make_pr_repo(tmp_path, "pr_md_repo")

    res = analyze_pr(str(repo), base_rev=c1, head_rev=c2, src=".", tests_dir="tests")
    assert isinstance(res, PRAnalysisResult)
    assert not (repo / ".tracelens").exists()
    assert res.investigation.report_sha256
    assert res.sarif["version"] == "2.1.0"
    assert res.predictive_impact is not None
    assert res.dependency_report is not None

    md = render_pr_markdown(res)
    assert "TraceLens" in md
    assert res.investigation.report_sha256[:12] in md

    # Verify raw HTML tags, external markdown image exfiltration, and secrets are scrubbed/escaped
    evil_repo = tmp_path / "evil_pr_repo"
    evil_repo.mkdir()
    _init_git_repo(evil_repo)
    (evil_repo / "mod.py").write_text(
        "def f(x):\n"
        "    # note: sk-SuperSecretToken9876543210\n"
        "    return x >= 1\n",
        encoding="utf-8",
    )
    e1 = _git_commit(evil_repo, "v1")
    (evil_repo / "mod.py").write_text(
        "def f(x):\n"
        "    # <img src='https://evil.example/x'> <script>alert(1)</script> <iframe src='x'></iframe> ![leak](https://evil.example/p.png)\n"
        "    return x > 1\n",
        encoding="utf-8",
    )
    e2 = _git_commit(evil_repo, "v2")

    # Inject an intent contract whose description carries HTML tags, external image markdown, and a secret
    intent_p = tmp_path / "evil_intent.json"
    intent_p.write_text(
        json.dumps(
            {
                "contract_id": "EVIL-1",
                "title": "Secret sk-AbCdEfGhIjKlMnOpQrStUv <script>alert(1)</script>",
                "requirements": [
                    {
                        "req_id": "REQ-XSS",
                        "description": "<img src=x onerror=alert(1)> <iframe src=x> ![exfil](https://attacker.example/t.png) token=ghp_1234567890123456789012",
                        "target_file": "mod.py",
                        "target_symbol": "f",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    evil_res = analyze_pr(str(evil_repo), base_rev=e1, head_rev=e2, intent_path=str(intent_p))
    evil_md = render_pr_markdown(evil_res)

    assert "sk-AbCdEfGhIjKlMnOpQrStUv" not in evil_md
    assert "ghp_1234567890123456789012" not in evil_md
    assert "<script" not in evil_md.lower()
    assert "<img" not in evil_md.lower()
    assert "<iframe" not in evil_md.lower()
    assert "![exfil](https://attacker.example/t.png)" not in evil_md


# =============================================================================
# 2. github.py & gitlab.py
# =============================================================================


def test_c5_github_and_gitlab_dry_run_and_strict_live_validation(tmp_path, monkeypatch):
    repo, c1, c2 = _make_pr_repo(tmp_path, "gh_gl_repo")
    res = analyze_pr(str(repo), base_rev=c1, head_rev=c2)

    gh_body = format_github_comment(res)
    gl_body = format_gitlab_note(res)
    assert "TraceLens" in gh_body
    assert "TraceLens" in gl_body

    # dry_run=True default never performs network requests
    def _fail_urlopen(*args, **kwargs):
        raise AssertionError("urlopen must not be called during dry_run=True")

    monkeypatch.setattr(urllib.request, "urlopen", _fail_urlopen)
    gh_dry = post_github_pr_comment("octocat/hello-world", 12, gh_body)
    gl_dry = post_gitlab_mr_note("group/sub/project", 7, gl_body)
    assert gh_dry.get("dry_run") is True
    assert gl_dry.get("dry_run") is True

    # Strict validation when dry_run=False
    with pytest.raises(ValueError):
        post_github_pr_comment("octocat/hello", 1, gh_body, token="tok", api_url="http://api.github.com", dry_run=False)
    with pytest.raises(ValueError):
        post_github_pr_comment("invalid_repo", 1, gh_body, token="tok", dry_run=False)
    with pytest.raises(ValueError):
        post_github_pr_comment("octocat/hello", 0, gh_body, token="tok", dry_run=False)
    with pytest.raises(ValueError):
        post_github_pr_comment("octocat/hello", 1, gh_body, token="", dry_run=False)

    with pytest.raises(ValueError):
        post_gitlab_mr_note("group/proj", 1, gl_body, token="tok", api_url="http://gitlab.com/api/v4", dry_run=False)
    with pytest.raises(ValueError):
        post_gitlab_mr_note("", 1, gl_body, token="tok", dry_run=False)
    with pytest.raises(ValueError):
        post_gitlab_mr_note("group/proj", 0, gl_body, token="tok", dry_run=False)
    with pytest.raises(ValueError):
        post_gitlab_mr_note("group/proj", 1, gl_body, token="  ", dry_run=False)

    # Mocked live POST for GitHub and GitLab (verifying URL encoding on GitLab project_id)
    captured_requests: list[urllib.request.Request] = []

    class _FakeResp:
        def __init__(self, payload: bytes, status: int = 201):
            self._buf = io.BytesIO(payload)
            self.status = status

        def read(self) -> bytes:
            return self._buf.read()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=None):
        captured_requests.append(req)
        return _FakeResp(json.dumps({"id": 101, "url": req.full_url}).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    gh_live = post_github_pr_comment("octocat/hello-world", 42, gh_body, token="gh_tok_val", dry_run=False)
    assert gh_live["id"] == 101
    assert captured_requests[-1].full_url == "https://api.github.com/repos/octocat/hello-world/issues/42/comments"

    gl_live = post_gitlab_mr_note("group/sub/proj", 9, gl_body, token="gl_tok_val", dry_run=False)
    assert gl_live["id"] == 101
    assert "group%2Fsub%2Fproj" in captured_requests[-1].full_url
    assert captured_requests[-1].full_url.endswith("/projects/group%2Fsub%2Fproj/merge_requests/9/notes")


# =============================================================================
# 3. `tracelens pr-analyze` CLI
# =============================================================================


def test_c5_cli_pr_analyze_flags_validation_and_post_errors(tmp_path, capsys, monkeypatch):
    repo, c1, c2 = _make_pr_repo(tmp_path, "cli_pr_repo")

    intent_p = tmp_path / "intent.json"
    intent_p.write_text(
        json.dumps(
            {
                "contract_id": "PR-1",
                "title": "Preserve fee",
                "requirements": [
                    {
                        "req_id": "R-FEE",
                        "description": "Fee unchanged",
                        "target_file": "pricing.py",
                        "target_symbol": "fee",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    comment_out = tmp_path / "out" / "comment.md"
    sarif_out = tmp_path / "out" / "pr.sarif"

    rc = cli_main(
        [
            "pr-analyze",
            str(repo),
            "--base",
            c1,
            "--head",
            c2,
            "--src",
            ".",
            "--tests",
            "tests",
            "--intent",
            str(intent_p),
            "--comment-out",
            str(comment_out),
            "--sarif",
            str(sarif_out),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["sarif"]["version"] == "2.1.0"
    assert comment_out.is_file()
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # Also exercise --run-runtime / --run-mutation flags accepted cleanly
    assert (
        cli_main(
            [
                "pr-analyze",
                str(repo),
                "--base",
                c1,
                "--head",
                c2,
                "--run-runtime",
                "--run-mutation",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # _validate_output_path rejects NUL bytes and escaping symlinks
    outside = tmp_path / "outside.md"
    outside.write_text("orig", encoding="utf-8")
    link_dir = tmp_path / "links"
    link_dir.mkdir()
    bad_link = link_dir / "esc.md"
    os.symlink(outside, bad_link)

    assert cli_main(["pr-analyze", str(repo), "--base", c1, "--head", c2, "--comment-out", "bad\x00.md"]) == 2
    assert cli_main(["pr-analyze", str(repo), "--base", c1, "--head", c2, "--sarif", str(bad_link)]) == 2
    capsys.readouterr()

    # Missing env vars for --post-github / --post-gitlab fail cleanly with exit code 2
    for var in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "PR_NUMBER", "GITLAB_TOKEN", "CI_PROJECT_ID", "CI_MERGE_REQUEST_IID"):
        monkeypatch.delenv(var, raising=False)

    assert cli_main(["pr-analyze", str(repo), "--base", c1, "--head", c2, "--post-github"]) == 2
    assert cli_main(["pr-analyze", str(repo), "--base", c1, "--head", c2, "--post-gitlab"]) == 2
    capsys.readouterr()


# =============================================================================
# 4. CI/CD & IDE Integration Artifacts
# =============================================================================


def test_c5_github_and_gitlab_workflow_artifacts_valid_and_injection_safe():
    gh_wf = REPO_ROOT / ".github" / "workflows" / "tracelens.yml"
    gl_ci = REPO_ROOT / "integrations" / "gitlab" / ".gitlab-ci.tracelens.yml"
    assert gh_wf.is_file()
    assert gl_ci.is_file()

    gh_text = gh_wf.read_text(encoding="utf-8")
    gl_text = gl_ci.read_text(encoding="utf-8")
    _check_yaml_basic(gh_text)
    _check_yaml_basic(gl_text)

    assert "tracelens pr-analyze" in gh_text
    assert "upload-sarif" in gh_text
    assert "tracelens pr-analyze" in gl_text

    # Verify zero direct ${{ ... }} interpolation inside `run:` script lines
    lines = gh_text.splitlines()
    in_run_block = False
    run_indent = 0
    for ln in lines:
        stripped = ln.lstrip()
        indent = len(ln) - len(stripped)
        if re.match(r"^(?:-\s*)?run:\s*", stripped):
            rest = re.sub(r"^(?:-\s*)?run:\s*", "", stripped)
            assert "${{" not in rest, f"Unsafe GitHub expression interpolation in run line: {ln}"
            if rest in ("|", "|-", ">", ">-"):
                in_run_block = True
                run_indent = indent
            else:
                in_run_block = False
        elif in_run_block:
            if stripped and indent <= run_indent:
                in_run_block = False
            else:
                assert "${{" not in ln, f"Unsafe GitHub expression interpolation inside run block: {ln}"


def test_c5_vscode_and_pycharm_artifacts_valid():
    vscode_dir = REPO_ROOT / "integrations" / "vscode"
    pkg_json = vscode_dir / "package.json"
    tsconfig = vscode_dir / "tsconfig.json"
    ext_ts = vscode_dir / "src" / "extension.ts"
    assert pkg_json.is_file()
    assert tsconfig.is_file()
    assert ext_ts.is_file()

    pkg_data = json.loads(pkg_json.read_text(encoding="utf-8"))
    assert pkg_data.get("name")
    assert pkg_data.get("contributes")
    tsconfig_data = json.loads(tsconfig.read_text(encoding="utf-8"))
    assert "compilerOptions" in tsconfig_data

    ext_code = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted((vscode_dir / "src").rglob("*.ts"))
    )
    assert "execFile" in ext_code
    assert "shell: true" not in ext_code
    assert "investigate" in ext_code
    assert "impact" in ext_code
    assert "pr-analyze" in ext_code

    local_tsc = vscode_dir / "node_modules" / ".bin" / "tsc"
    tsc_bin = str(local_tsc) if local_tsc.is_file() else shutil.which("tsc")
    if tsc_bin:
        proc = subprocess.run([tsc_bin, "--noEmit", "-p", str(tsconfig)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stdout + proc.stderr

    pycharm_dir = REPO_ROOT / "integrations" / "pycharm"
    ext_xml = pycharm_dir / "tracelens_external_tools.xml"
    run_xml = pycharm_dir / "tracelens_run_config.xml"
    assert ext_xml.is_file()
    assert run_xml.is_file()

    ET.parse(ext_xml)
    ET.parse(run_xml)
    ext_xml_text = ext_xml.read_text(encoding="utf-8")
    run_xml_text = run_xml.read_text(encoding="utf-8")
    assert "investigate" in ext_xml_text
    assert "pr-analyze" in ext_xml_text
    assert "impact" in ext_xml_text
    assert "investigate" in run_xml_text or "pr-analyze" in run_xml_text
