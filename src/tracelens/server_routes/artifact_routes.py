"""Capsule export/replay and report generation HTTP routes."""

from __future__ import annotations

import json
import pathlib
from http import HTTPStatus
from typing import Any

from tracelens.contracts import investigation_result_from_dict
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.security import sha256_bytes
from tracelens.server_routes.http_utils import call_service_with_activity, resolve_project_id_for_repo, svc
from tracelens.server_routes.router import ApiError, RouteContext, route
from tracelens.service import _validate_output_path


def generate_report_from_investigation_dict(
    investigation_dict: dict[str, Any],
    fmt: str,
    out_path: str,
) -> dict[str, Any]:
    """Reconstruct InvestigationResult + CorrelatedReport and write HTML/PDF/SARIF/JSON report."""
    if not isinstance(investigation_dict, dict):
        raise ValueError("investigation payload must be a dict")
    norm_fmt = str(fmt or "").strip().lower()
    if norm_fmt not in {"html", "pdf", "sarif", "json"}:
        raise ValueError(f"Unsupported report format {fmt!r}; expected one of html, pdf, sarif, json")

    resolved_out = _validate_output_path(out_path)
    inv = investigation_result_from_dict(investigation_dict)
    report = inv.correlated_report
    call_edges = [edge for rec in inv.runtime_records for edge in rec.call_edges] or None

    if norm_fmt == "html":
        content = render_html_report(report, call_edges=call_edges, investigation=inv)
        pathlib.Path(resolved_out).write_text(content, encoding="utf-8")
    elif norm_fmt == "pdf":
        render_pdf_report(report, resolved_out, investigation=inv)
    elif norm_fmt == "sarif":
        sarif_obj = render_sarif(report, investigation=inv)
        pathlib.Path(resolved_out).write_text(json.dumps(sarif_obj, indent=2), encoding="utf-8")
    else:
        pathlib.Path(resolved_out).write_text(json.dumps(inv.to_dict(), indent=2), encoding="utf-8")

    file_sha = sha256_bytes(pathlib.Path(resolved_out).read_bytes())
    return {
        "format": norm_fmt,
        "file_path": resolved_out,
        "sha256": file_sha,
        "investigation_id": inv.investigation_id,
    }


@route("POST", "/api/v1/capsule/export")
def _capsule_export(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    out_path = body.get("out") or body.get("out_path")
    if not out_path:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing 'out' path")
    inv_json_path = body.get("investigation_json_path") or body.get("investigation_json")
    inv_id = body.get("investigation_id")
    base_rev = body.get("base") or body.get("base_rev")
    head_rev = body.get("head") or body.get("head_rev")

    if inv_json_path:
        service_mod = svc()
        res = call_service_with_activity(
            ctx.server,
            "capsule.export",
            None,
            f"Export capsule -> {out_path}",
            lambda: service_mod.svc_export_capsule(
                str(inv_json_path), str(out_path), base_rev=base_rev, head_rev=head_rev
            ),
            lambda r: {"capsule_id": r.get("capsule_id"), "capsule_sha256": r.get("capsule_sha256")},
        )
        return HTTPStatus.OK, res

    if inv_id:
        rec = ctx.server.store.get_investigation(str(inv_id))
        if rec is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {inv_id}")
        from tracelens.capsule.capsule import export_capsule

        def _export_from_store() -> dict[str, Any]:
            inv_obj = investigation_result_from_dict(rec["result"])
            resolved = _validate_output_path(str(out_path))
            return export_capsule(inv_obj, resolved, base_rev=base_rev, head_rev=head_rev)

        res = call_service_with_activity(
            ctx.server,
            "capsule.export",
            rec.get("project_id"),
            f"Export capsule for {inv_id}",
            _export_from_store,
            lambda r: {"capsule_id": r.get("capsule_id"), "capsule_sha256": r.get("capsule_sha256")},
        )
        return HTTPStatus.OK, res

    raise ApiError(HTTPStatus.BAD_REQUEST, "Provide 'investigation_json_path' or 'investigation_id'")


@route("POST", "/api/v1/capsule/replay")
def _capsule_replay(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    cap_path = body.get("capsule_path")
    if not cap_path:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing 'capsule_path'")
    authorize_exec = bool(body.get("authorize_exec", False))
    repo_root = body.get("repo_root") or body.get("repo")
    service_mod = svc()
    res = call_service_with_activity(
        ctx.server,
        "capsule.replay",
        resolve_project_id_for_repo(ctx.server, str(repo_root)) if repo_root else None,
        f"Replay capsule {cap_path} (authorize_exec={authorize_exec})",
        lambda: service_mod.svc_replay_capsule(
            str(cap_path),
            authorize_exec=authorize_exec,
            repo_root=str(repo_root) if repo_root else None,
        ),
        lambda r: {"integrity_ok": r.get("integrity_ok"), "witnesses_replayed": r.get("witnesses_replayed")},
    )
    return HTTPStatus.OK, res


@route("GET", "/api/v1/reports")
def _list_reports(ctx: RouteContext) -> tuple[int, Any]:
    pid = ctx.query.get("project_id", [None])[0]
    iid = ctx.query.get("investigation_id", [None])[0]
    return HTTPStatus.OK, {
        "reports": ctx.server.store.list_reports(project_id=pid, investigation_id=iid)
    }


@route("POST", "/api/v1/reports/generate")
def _generate_report(ctx: RouteContext) -> tuple[int, Any]:
    body = ctx.body
    fmt = str(body.get("format") or "html").strip().lower()
    out_path = body.get("out_path") or body.get("output_path") or body.get("out")
    if not out_path:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing 'out_path'")
    inv_id = body.get("investigation_id")
    inv_payload = body.get("investigation")
    project_id = body.get("project_id")

    if inv_payload is None:
        if not inv_id:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Provide 'investigation_id' or 'investigation'")
        stored = ctx.server.store.get_investigation(str(inv_id))
        if stored is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {inv_id}")
        inv_payload = stored["result"]
        if project_id is None:
            project_id = stored.get("project_id")

    service_mod = svc()
    gen_fn = getattr(
        service_mod, "generate_report_from_investigation_dict", generate_report_from_investigation_dict
    )
    gen = call_service_with_activity(
        ctx.server,
        "reports.generate",
        project_id,
        f"Generate {fmt.upper()} report -> {out_path}",
        lambda: gen_fn(inv_payload, fmt, str(out_path)),
        lambda r: {"format": r["format"], "sha256": r["sha256"], "file_path": r["file_path"]},
    )
    saved_rpt = ctx.server.store.save_report(
        format_name=gen["format"],
        file_path=gen["file_path"],
        sha256=gen["sha256"],
        investigation_id=gen.get("investigation_id") or inv_id,
        project_id=project_id,
    )
    return HTTPStatus.OK, saved_rpt
