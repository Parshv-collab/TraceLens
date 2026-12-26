"""Developer workflow integrations for GitHub PRs, GitLab MRs, and CI/IDE tooling (C5)."""

from __future__ import annotations

from tracelens.integrations.github import format_github_comment, post_github_pr_comment
from tracelens.integrations.gitlab import format_gitlab_note, post_gitlab_mr_note
from tracelens.integrations.pr_analyzer import (
    PRAnalysisResult,
    analyze_pr,
    render_pr_markdown,
)

__all__ = [
    "PRAnalysisResult",
    "analyze_pr",
    "format_github_comment",
    "format_gitlab_note",
    "post_github_pr_comment",
    "post_gitlab_mr_note",
    "render_pr_markdown",
]
