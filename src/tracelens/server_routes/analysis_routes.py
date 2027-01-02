"""Investigation & semantic/PR analysis HTTP routes."""

from __future__ import annotations

import inspect
from http import HTTPStatus
from typing import Any

from tracelens.server_routes.http_utils import (
    call_service_with_activity,
    parse_strict_int,
    resolve_repo_from_body,
    svc,
)
from tracelens.server_routes.router import ApiError, RouteContext, route


@route("GET", "/api/v1/investigations")
def _list_investigations(ctx: RouteContext) -> tuple[int, Any]:
    pid = ctx.query.get("project_id", [None])[0]
    raw_limit = ctx.query.get("limit", ["50"])[0]
    try:
        limit = int(raw_limit)
    except ValueError:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid limit parameter") from None
    return HTTPStatus.OK, {
        "investigations": ctx.server.store.list_investigations(project_id=pid, limit=limit)
    }


@route("GET", "/api/v1/investigations/{investigation_id}")
def _get_investigation(ctx: RouteContext) -> tuple[int, Any]:
    iid = ctx.params["investigation_id"]
    inv = ctx.server.store.get_investigation(iid)
    if inv is None:
        raise ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {iid}")
    return HTTPStatus.OK, inv


@route("POST", "/api/v1/investigations/run")
def _run_investigation(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    service_mod = svc()
    sig_params = inspect.signature(service_mod.svc_investigate).parameters
    kwargs: dict[str, Any] = {
        "repo": repo,
        "base": str(body.get("base") or "HEAD"),
        "head": str(body.get("head") or "HEAD"),
        "src": str(body.get("src") or (proj["src_dir"] if proj else ".")),
        "tests": str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
        "entry": body.get("entry"),
        "run_runtime": bool(body.get("run_runtime", False)),
        "run_mutation": bool(body.get("run_mutation", False)),
        "synth_tests": bool(body.get("synth_tests", False)),
        "max_commits": parse_strict_int(body.get("max_commits", 20), "max_commits", min_val=1),
        "bisect": bool(body.get("bisect", False)),
        "read_only": bool(body.get("read_only", False)),
        "intent": body.get("intent"),
        "export_capsule_path": body.get("export_capsule_path") or body.get("export_capsule"),
        "html": body.get("html"),
        "pdf": body.get("pdf"),
        "sarif": body.get("sarif"),
        "out_json": body.get("out_json"),
    }
    for extra_key in (
        "check_drift",
        "include_flakiness",
        "run_flakiness",
        "include_dependencies",
        "allow_sandboxed_propagation",
        "validate_history",
        "verify_patches",
        "open_ended",
    ):
        if extra_key in sig_params and extra_key in body:
            kwargs[extra_key] = bool(body[extra_key])
    if "budget" in sig_params and isinstance(body.get("budget"), dict):
        kwargs["budget"] = dict(body["budget"])

    inv_dict = call_service_with_activity(
        ctx.server,
        "investigations.run",
        pid,
        f"Investigation on {repo} ({kwargs['base']}..{kwargs['head']})",
        lambda: service_mod.svc_investigate(**kwargs),
        lambda r: {
            "investigation_id": r.get("investigation_id"),
            "report_sha256": r.get("report_sha256"),
        },
    )
    ctx.server.store.save_investigation(
        inv_dict,
        project_id=pid,
        base_rev=kwargs["base"],
        head_rev=kwargs["head"],
    )
    return HTTPStatus.OK, inv_dict


@route("POST", "/api/v1/discovery/run")
def _run_discovery(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    service_mod = svc()
    kwargs: dict[str, Any] = {
        "repo": repo,
        "base": str(body.get("base") or "HEAD~1"),
        "head": str(body.get("head") or "HEAD"),
        "src": str(body.get("src") or (proj["src_dir"] if proj else ".")),
        "tests": str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
        "max_commits": parse_strict_int(body.get("max_commits", 20), "max_commits", min_val=1),
        "read_only": bool(body.get("read_only", True)),
        "static_only": bool(body.get("static_only", False)),
        "verify_patches": bool(body.get("verify_patches", True)),
        "validate_history": bool(body.get("validate_history", False)),
        "intent": body.get("intent"),
        "export_capsule_path": body.get("export_capsule_path") or body.get("export_capsule"),
        "html": body.get("html"),
        "pdf": body.get("pdf"),
        "sarif": body.get("sarif"),
        "out_json": body.get("out_json"),
        "budget": dict(body["budget"]) if isinstance(body.get("budget"), dict) else None,
    }
    inv_dict = call_service_with_activity(
        ctx.server,
        "discovery.run",
        pid,
        f"Open-ended discovery on {repo} ({kwargs['base']}..{kwargs['head']})",
        lambda: service_mod.svc_discover(**kwargs),
        lambda r: {
            "investigation_id": r.get("investigation_id"),
            "report_sha256": r.get("report_sha256"),
        },
    )
    ctx.server.store.save_investigation(
        inv_dict,
        project_id=pid,
        base_rev=kwargs["base"],
        head_rev=kwargs["head"],
    )
    return HTTPStatus.OK, inv_dict


@route("POST", "/api/v1/analysis/check-expr")
def _check_expr(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    expr_old = body.get("expr_old")
    expr_new = body.get("expr_new")
    if not isinstance(expr_old, str) or not isinstance(expr_new, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "expr_old and expr_new must be strings")
    types_arg = body.get("types") or ()
    if isinstance(types_arg, dict):
        types_seq = tuple(f"{k}={v}" for k, v in types_arg.items())
    elif isinstance(types_arg, list):
        types_seq = tuple(str(x) for x in types_arg)
    else:
        raise ApiError(HTTPStatus.BAD_REQUEST, "types must be a list of VAR=TYPE or a dict")
    bounds_arg = body.get("bounds")
    if bounds_arg is not None:
        if not isinstance(bounds_arg, (list, tuple)) or len(bounds_arg) != 2:
            raise ApiError(HTTPStatus.BAD_REQUEST, "bounds must be [lo, hi]")
        bounds = (
            parse_strict_int(bounds_arg[0], "bounds[0]"),
            parse_strict_int(bounds_arg[1], "bounds[1]"),
        )
    else:
        bounds = None
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "analysis.check-expr",
        None,
        "Semantic check-expr comparison",
        lambda: service_mod.svc_check_expr(expr_old, expr_new, types=types_seq, bounds=bounds),
        lambda r: {"status": r.get("status"), "solver_backend": r.get("solver_backend")},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/analysis/verify-refactor")
def _verify_refactor(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    base = str(body.get("base") or "HEAD~1")
    head = str(body.get("head") or "HEAD")
    src = str(body.get("src") or (proj["src_dir"] if proj else "."))
    service_mod = svc()
    items = call_service_with_activity(
        ctx.server,
        "analysis.verify-refactor",
        pid,
        f"Verify refactor {base}..{head}",
        lambda: service_mod.svc_verify_refactor(repo, base=base, head=head, src=src),
        lambda r: {"count": len(r) if isinstance(r, list) else 0},
    )
    return HTTPStatus.OK, {"items": items, "results": items}


@route("POST", "/api/v1/analysis/mine-domains")
def _mine_domains(ctx: RouteContext) -> tuple[int, Any]:
    project, pid, _ = resolve_repo_from_body(ctx.server, ctx.body, key="project")
    margin = parse_strict_int(ctx.body.get("margin", 2), "margin", min_val=0)
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "analysis.mine-domains",
        pid,
        f"Mine domains for {project}",
        lambda: service_mod.svc_mine_domains(project, margin=margin),
        lambda r: {"functions_count": len(r) if isinstance(r, dict) else 0},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/analysis/pr")
def _analyze_pr(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    repo, pid, proj = resolve_repo_from_body(ctx.server, body, key="repo")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "analysis.pr",
        pid,
        f"PR analysis on {repo}",
        lambda: service_mod.svc_pr_analyze(
            repo,
            base=str(body.get("base") or "HEAD~1"),
            head=str(body.get("head") or "HEAD"),
            src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
            tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
            intent=body.get("intent"),
            comment_out=body.get("comment_out"),
            sarif=body.get("sarif"),
            run_runtime=bool(body.get("run_runtime", False)),
            run_mutation=bool(body.get("run_mutation", False)),
            post_github=bool(body.get("post_github", False)),
            post_gitlab=bool(body.get("post_gitlab", False)),
        ),
        lambda r: {"investigation_id": r.get("investigation_id")},
    )
    return HTTPStatus.OK, res
