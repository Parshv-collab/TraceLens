"""Overview, projects, activities, settings, and monitor HTTP routes."""

from __future__ import annotations

import math
from http import HTTPStatus
from typing import Any

from tracelens.contracts import PLATFORM_VERSION
from tracelens.server_routes.http_utils import parse_positive_float
from tracelens.server_routes.router import ApiError, RouteContext, route


@route("GET", "/api/v1/overview")
def _get_overview(ctx: RouteContext) -> tuple[int, Any]:
    ov = ctx.server.store.get_overview()
    ov["monitor"] = ctx.server.monitor.status()
    ov["version"] = PLATFORM_VERSION
    return HTTPStatus.OK, ov


@route("GET", "/api/v1/projects")
def _list_projects(ctx: RouteContext) -> tuple[int, Any]:
    return HTTPStatus.OK, {"projects": ctx.server.store.list_projects()}


@route("POST", "/api/v1/projects")
def _register_project(ctx: RouteContext) -> tuple[int, Any]:
    repo_path = ctx.body.get("repo_path") or ctx.body.get("path")
    if not isinstance(repo_path, str) or not repo_path.strip():
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing or invalid 'repo_path' string")
    raw_name = ctx.body.get("name")
    if raw_name is not None and not isinstance(raw_name, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Project 'name' must be a string")
    cfg = ctx.body.get("config") if isinstance(ctx.body.get("config"), dict) else None
    proj = ctx.server.store.register_project(
        repo_path=repo_path,
        name=raw_name,
        src_dir=str(ctx.body.get("src_dir") or "."),
        tests_dir=str(ctx.body.get("tests_dir") or "tests"),
        config=cfg,
    )
    ctx.server.store.record_activity(
        op_name="projects.register",
        status="completed",
        summary=f"Registered project {proj['name']}",
        project_id=proj["project_id"],
        details={"repo_path": proj["repo_path"]},
    )
    return HTTPStatus.CREATED, proj


@route("DELETE", "/api/v1/projects/{project_id}")
def _delete_project(ctx: RouteContext) -> tuple[int, Any]:
    pid = ctx.params["project_id"]
    if not ctx.server.store.delete_project(pid):
        raise ApiError(HTTPStatus.NOT_FOUND, f"Project not found: {pid}")
    ctx.server.store.record_activity(
        op_name="projects.delete",
        status="completed",
        summary=f"Removed project {pid}",
        project_id=None,
        details={"project_id": pid},
    )
    return HTTPStatus.OK, {"deleted": True, "project_id": pid}


@route("GET", "/api/v1/activities")
def _list_activities(ctx: RouteContext) -> tuple[int, Any]:
    pid = ctx.query.get("project_id", [None])[0]
    op_name = ctx.query.get("op_name", [None])[0]
    raw_limit = ctx.query.get("limit", ["100"])[0]
    try:
        limit = int(raw_limit)
    except ValueError:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid limit parameter") from None
    return HTTPStatus.OK, {
        "activities": ctx.server.store.list_activities(project_id=pid, op_name=op_name, limit=limit)
    }


@route("GET", "/api/v1/settings")
def _get_settings(ctx: RouteContext) -> tuple[int, Any]:
    return HTTPStatus.OK, {"settings": ctx.server.store.get_all_settings()}


@route("PUT", "/api/v1/settings")
def _put_settings(ctx: RouteContext) -> tuple[int, Any]:
    updates = ctx.body.get("settings") if isinstance(ctx.body.get("settings"), dict) else ctx.body
    if not isinstance(updates, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Settings payload must be an object")
    if "monitor_interval_s" in updates:
        raw_iv = updates["monitor_interval_s"]
        if isinstance(raw_iv, bool) or not isinstance(raw_iv, (int, float)):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid monitor_interval_s")
        iv_val = float(raw_iv)
        if not math.isfinite(iv_val) or iv_val <= 0.0:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid monitor_interval_s")
        ctx.server.monitor.set_interval(iv_val)
    updated = ctx.server.store.update_settings(updates)
    ctx.server.store.record_activity(
        op_name="settings.update",
        status="completed",
        summary=f"Updated {len(updates)} setting(s)",
        details={"keys": sorted(updates.keys())},
    )
    return HTTPStatus.OK, {"settings": updated}


@route("GET", "/api/v1/monitor/status")
def _monitor_status(ctx: RouteContext) -> tuple[int, Any]:
    return HTTPStatus.OK, ctx.server.monitor.status()


@route("POST", "/api/v1/monitor/start")
def _monitor_start(ctx: RouteContext) -> tuple[int, Any]:
    if "interval_s" in ctx.body and ctx.body["interval_s"] is not None:
        ctx.server.monitor.set_interval(parse_positive_float(ctx.body["interval_s"], "interval_s"))
    st = ctx.server.monitor.start()
    ctx.server.store.record_activity(
        op_name="monitor.start",
        status="completed",
        summary=f"Started AST-only background monitor (interval={st['interval_s']}s)",
        details=st,
    )
    return HTTPStatus.OK, st


@route("POST", "/api/v1/monitor/stop")
def _monitor_stop(ctx: RouteContext) -> tuple[int, Any]:
    st = ctx.server.monitor.stop()
    ctx.server.store.record_activity(
        op_name="monitor.stop",
        status="completed",
        summary="Stopped background monitor",
        details=st,
    )
    return HTTPStatus.OK, st
