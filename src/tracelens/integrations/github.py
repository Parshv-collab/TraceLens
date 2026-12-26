"""GitHub PR comment formatting and offline-safe posting integration (C5)."""

from __future__ import annotations

import json
import re
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from tracelens.integrations.pr_analyzer import PRAnalysisResult, render_pr_markdown
from tracelens.security import RedactionPolicy

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _scrub_secret(text: str, token: str | None = None) -> str:
    pol = RedactionPolicy()
    out = text
    if token and token.strip():
        out = out.replace(token.strip(), pol.redacted_marker)
    return pol.redact_text(out)


def _validate_github_inputs(
    repo: str,
    pr_number: int,
    api_url: str,
) -> tuple[str, int, str]:
    if not isinstance(repo, str) or not _GITHUB_REPO_RE.match(repo):
        raise ValueError(f"Invalid GitHub repository '{repo!r}'; expected 'owner/name'.")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", "..") or ".." in owner or ".." in name:
        raise ValueError(f"Invalid GitHub repository '{repo!r}'.")

    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
        raise ValueError(f"Invalid PR number: {pr_number!r}; must be a positive integer.")

    if not isinstance(api_url, str) or not api_url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in api_url):
        raise ValueError("Invalid GitHub api_url.")
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme != "https" or not parsed.netloc or "@" in parsed.netloc:
        raise ValueError(f"GitHub api_url must use https:// scheme without userinfo: {api_url!r}")

    clean_api = api_url.rstrip("/")
    return repo, pr_number, clean_api


def format_github_comment(result: PRAnalysisResult) -> str:
    """Format a PRAnalysisResult into a sanitized GitHub PR Markdown comment."""
    return render_pr_markdown(result)


def post_github_pr_comment(
    repo: str,
    pr_number: int,
    body: str,
    token: str | None = None,
    api_url: str = "https://api.github.com",
    dry_run: bool = True,
) -> dict[str, Any]:
    """Post or dry-run preview a GitHub PR comment (offline-safe by default)."""
    clean_repo, clean_pr, clean_api = _validate_github_inputs(repo, pr_number, api_url)
    if not isinstance(body, str):
        raise ValueError("Comment body must be a string.")

    pol = RedactionPolicy()
    clean_body = _scrub_secret(body, token)
    endpoint = f"{clean_api}/repos/{clean_repo}/issues/{clean_pr}/comments"
    payload = {"body": clean_body}

    if dry_run:
        return {
            "dry_run": True,
            "posted": False,
            "url": endpoint,
            "repo": clean_repo,
            "pr_number": clean_pr,
            "payload": payload,
        }

    if not isinstance(token, str) or not token.strip():
        raise ValueError("GitHub token is required when dry_run=False.")
    clean_token = token.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_token):
        raise ValueError("GitHub token contains forbidden control characters.")

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {clean_token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "TraceLens-Platform",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status_code = int(getattr(resp, "status", 200))
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            err_body = ""
        msg = _scrub_secret(f"GitHub API HTTP {exc.code}: {err_body or exc.reason}", clean_token)
        raise RuntimeError(msg) from None
    except (urllib.error.URLError, OSError) as exc:
        msg = _scrub_secret(f"GitHub API request failed: {exc}", clean_token)
        raise RuntimeError(msg) from None

    parsed_resp: Any = {}
    if raw_resp.strip():
        try:
            parsed_resp = json.loads(raw_resp)
        except json.JSONDecodeError:
            parsed_resp = {"raw": _scrub_secret(raw_resp, clean_token)}

    scrubbed_resp = pol.redact_structure(parsed_resp)
    result: dict[str, Any] = {
        "dry_run": False,
        "posted": True,
        "status": status_code,
        "url": endpoint,
        "repo": clean_repo,
        "pr_number": clean_pr,
        "response": scrubbed_resp,
    }
    if isinstance(scrubbed_resp, dict):
        for k, v in scrubbed_resp.items():
            result.setdefault(k, v)
    return result
