"""Runtime, drift, mutation, test-synthesis, and flakiness HTTP routes."""

from __future__ import annotations

import inspect
from http import HTTPStatus
from typing import Any

from tracelens.server_routes.http_utils import call_service_with_activity, resolve_repo_from_body, svc
from tracelens.server_routes.router import ApiError, RouteContext, route


@route("POST", "/api/v1/runtime/record")
def _runtime_record(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    if bool(body.get("interactive", False)):
        raise ApiError(HTTPStatus.BAD_REQUEST, "interactive=True is not supported via Desktop API")
    project, pid, _ = resolve_repo_from_body(ctx.server, body, key="project")
    env_arg = body.get("env") or ()
    if isinstance(env_arg, dict):
        env_seq = tuple(f"{k}={v}" for k, v in env_arg.items())
    elif isinstance(env_arg, (list, tuple)):
        env_seq = tuple(str(x) for x in env_arg)
    else:
        raise ApiError(HTTPStatus.BAD_REQUEST, "env must be a list of KEY=VALUE or a dict")
    target_args = tuple(str(x) for x in (body.get("target_args") or ()))
    service_mod = svc()
    rec_params = inspect.signature(service_mod.svc_record).parameters
    rec_kwargs: dict[str, Any] = {
        "entry": body.get("entry"),
        "env": env_seq,
        "timeout": float(body.get("timeout", 30.0)),
        "interactive": False,
        "target_args": target_args,
    }
    if "allow_interactive" in rec_params:
        rec_kwargs["allow_interactive"] = False
    res = call_service_with_activity(
        ctx.server,
        "runtime.record",
        pid,
        f"Record runtime trace for {project}",
        lambda: service_mod.svc_record(project, **rec_kwargs),
        lambda r: {"id": r.get("id"), "exit_status": r.get("exit_status")},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/runtime/history")
def _runtime_history(ctx: RouteContext) -> tuple[int, Any]:
    project, pid, _ = resolve_repo_from_body(ctx.server, ctx.body, key="project")
    service_mod = svc()
    runs = call_service_with_activity(
        ctx.server,
        "runtime.history",
        pid,
        f"List runtime history for {project}",
        lambda: service_mod.svc_history(project),
        lambda r: {"count": len(r) if isinstance(r, list) else 0},
    )
    return HTTPStatus.OK, {"runs": runs}


@route("POST", "/api/v1/runtime/compare")
def _runtime_compare(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, _ = resolve_repo_from_body(ctx.server, body, key="project")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "runtime.compare",
        pid,
        f"Compare runtime runs for {project}",
        lambda: service_mod.svc_compare(project, prev=body.get("prev"), curr=body.get("curr")),
        lambda r: {"labels": r.get("labels", [])},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/runtime/drift")
def _runtime_drift(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, _ = resolve_repo_from_body(ctx.server, body, key="project")
    baseline = str(body.get("baseline") or "default")
    capture = bool(body.get("capture_baseline", False))
    window = int(body.get("window", 5))
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "runtime.drift",
        pid,
        f"Behavioural drift ({'capture' if capture else 'detect'}) for {project}",
        lambda: service_mod.svc_drift(project, baseline=baseline, capture_baseline=capture, window=window),
        lambda _r: {"baseline": baseline, "capture_baseline": capture},
    )
    ctx.server.store.save_drift_snapshot(label=baseline, payload=res, project_id=pid)
    return HTTPStatus.OK, res


@route("POST", "/api/v1/mutation/run")
def _mutation_run(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, proj = resolve_repo_from_body(ctx.server, body, key="project")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "mutation.run",
        pid,
        f"Run mutation testing on {project}",
        lambda: service_mod.svc_mutate(
            project,
            src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
            tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
            base=str(body.get("base") or "HEAD"),
            use_all=bool(body.get("all", body.get("use_all", False))),
            jobs=int(body["jobs"]) if body.get("jobs") is not None else None,
            min_score=float(body["min_score"]) if body.get("min_score") is not None else None,
            semantic=bool(body.get("semantic", False)),
            runner=str(body.get("runner") or "auto"),
        ),
        lambda r: {"summary": r.get("summary", {})},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/mutation/synth-tests")
def _mutation_synth_tests(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, proj = resolve_repo_from_body(ctx.server, body, key="project")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "mutation.synth-tests",
        pid,
        f"Synthesize tests for {project}",
        lambda: service_mod.svc_synth_tests(
            project,
            src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
            tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
            base=str(body.get("base") or "HEAD"),
            use_all=bool(body.get("all", body.get("use_all", False))),
            framework=str(body.get("framework") or "pytest"),
            out=body.get("out"),
        ),
        lambda r: {"synthesized_count": r.get("count", len(r.get("tests", [])))},
    )
    return HTTPStatus.OK, res


@route("POST", "/api/v1/mutation/flakiness")
def _mutation_flakiness(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    project, pid, proj = resolve_repo_from_body(ctx.server, body, key="project")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "mutation.flakiness",
        pid,
        f"Flakiness analysis for {project}",
        lambda: service_mod.svc_flakiness(
            project,
            tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
            runs=int(body.get("runs", 3)),
            runner=str(body.get("runner") or "auto"),
            static_only=bool(body.get("static_only", True)),
            test_filter=body.get("test_filter") or body.get("filter"),
        ),
        lambda r: {"runs_executed": r.get("runs_executed"), "static_only": r.get("static_only")},
    )
    return HTTPStatus.OK, res
