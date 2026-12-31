"""GitLab MR note formatting and offline-safe posting integration (C5)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from tracelens.integrations.pr_analyzer import PRAnalysisResult, render_pr_markdown
from tracelens.security import RedactionPolicy


def _scrub_secret(text: str, token: str | None = None) -> str:
    pol = RedactionPolicy()
    out = text
    if token and token.strip():
        out = out.replace(token.strip(), pol.redacted_marker)
    return pol.redact_text(out)


def _validate_gitlab_inputs(
    project_id: str | int,
    mr_iid: int,
    api_url: str,
) -> tuple[str, int, str]:
    if isinstance(project_id, bool) or not isinstance(project_id, (str, int)):
        raise ValueError(f"Invalid GitLab project_id: {project_id!r}")
    pid_str = str(project_id).strip()
    if not pid_str or any(ord(ch) < 32 or ord(ch) == 127 for ch in pid_str):
        raise ValueError(f"Invalid GitLab project_id: {project_id!r}")

    if not isinstance(mr_iid, int) or isinstance(mr_iid, bool) or mr_iid <= 0:
        raise ValueError(f"Invalid GitLab MR IID: {mr_iid!r}; must be a positive integer.")

    if not isinstance(api_url, str) or not api_url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in api_url):
        raise ValueError("Invalid GitLab api_url.")
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme != "https" or not parsed.netloc or "@" in parsed.netloc:
        raise ValueError(f"GitLab api_url must use https:// scheme without userinfo: {api_url!r}")

    clean_api = api_url.rstrip("/")
    return pid_str, mr_iid, clean_api


def format_gitlab_note(result: PRAnalysisResult) -> str:
    """Format a PRAnalysisResult into a sanitized GitLab Merge Request note."""
    return render_pr_markdown(result)


def post_gitlab_mr_note(
    project_id: str,
    mr_iid: int,
    body: str,
    token: str | None = None,
    api_url: str = "https://gitlab.com/api/v4",
    dry_run: bool = True,
) -> dict[str, Any]:
    """Post or dry-run preview a GitLab MR note (offline-safe by default)."""
    clean_pid, clean_mr_iid, clean_api = _validate_gitlab_inputs(project_id, mr_iid, api_url)
    if not isinstance(body, str):
        raise ValueError("Note body must be a string.")

    pol = RedactionPolicy()
    clean_body = _scrub_secret(body, token)
    encoded_pid = urllib.parse.quote(clean_pid, safe="")
    endpoint = f"{clean_api}/projects/{encoded_pid}/merge_requests/{clean_mr_iid}/notes"
    payload = {"body": clean_body}

    if dry_run:
        return {
            "dry_run": True,
            "posted": False,
            "url": endpoint,
            "project_id": clean_pid,
            "mr_iid": clean_mr_iid,
            "payload": payload,
        }

    if not isinstance(token, str) or not token.strip():
        raise ValueError("GitLab token is required when dry_run=False.")
    clean_token = token.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_token):
        raise ValueError("GitLab token contains forbidden control characters.")

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "PRIVATE-TOKEN": clean_token,
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "TraceLens-Platform",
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
        msg = _scrub_secret(f"GitLab API HTTP {exc.code}: {err_body or exc.reason}", clean_token)
        raise RuntimeError(msg) from None
    except (urllib.error.URLError, OSError) as exc:
        msg = _scrub_secret(f"GitLab API request failed: {exc}", clean_token)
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
        "project_id": clean_pid,
        "mr_iid": clean_mr_iid,
        "response": scrubbed_resp,
    }
    if isinstance(scrubbed_resp, dict):
        for k, v in scrubbed_resp.items():
            result.setdefault(k, v)
    return result
