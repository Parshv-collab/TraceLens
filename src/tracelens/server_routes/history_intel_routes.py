"""Git history, dependency, and predictive impact HTTP routes."""

from __future__ import annotations

from http import HTTPStatus
from typing import Any

from tracelens.server_routes.http_utils import call_service_with_activity, resolve_repo_from_body, svc
from tracelens.server_routes.router import ApiError, RouteContext, route


@route("POST", "/api/v1/history/diff")
def _history_diff(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    base = body.get("base")
    if not base:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing 'base' revision")
    head = str(body.get("head") or "HEAD")
    src = str(body.get("src") or (proj["src_dir"] if proj else "."))
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "history.diff",
        pid,
        f"History diff {base}..{head}",
        lambda: service_mod.svc_history_diff(repo, str(base), head=head, src=src),
        lambda r: {"expression_diffs": len(r.get("expression_diffs", []))},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/history/bisect")
def _history_bisect(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, _ = resolve_repo_from_body(ctx.server, body, key="repo")
    good_rev = body.get("good_rev") or body.get("good")
    bad_rev = body.get("bad_rev") or body.get("bad")
    file_path = body.get("file")
    func_name = body.get("func")
    if not (good_rev and bad_rev and file_path and func_name):
        raise ApiError(HTTPStatus.BAD_REQUEST, "good_rev, bad_rev, file, and func are required")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "history.bisect",
        pid,
        f"Semantic bisect {good_rev}..{bad_rev} on {file_path}:{func_name}",
        lambda: service_mod.svc_bisect(repo, str(good_rev), str(bad_rev), str(file_path), str(func_name)),
        lambda r: {"first_bad_commit": r.get("first_bad_commit")},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/dependencies/analyze")
def _dependencies_analyze(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, proj = resolve_repo_from_body(ctx.server, body, key="project")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "dependencies.analyze",
        pid,
        f"Dependency analysis for {project}",
        lambda: service_mod.svc_deps(
            project,
            base=body.get("base"),
            head=body.get("head"),
            src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
        ),
        lambda r: {"findings_count": len(r.get("findings", []))},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/impact/analyze")
def _impact_analyze(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "impact.analyze",
        pid,
        f"Predictive impact analysis for {repo}",
        lambda: service_mod.svc_impact(
            repo,
            base=str(body.get("base") or "HEAD"),
            head=str(body.get("head") or "HEAD"),
            src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
            max_commits=int(body.get("max_commits", 20)),
            top=int(body.get("top", 20)),
        ),
        lambda r: {"symbols_count": len(r.get("symbol_scores", []))},
    )
    return HTTPStatus.OK, res
