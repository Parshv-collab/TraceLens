"""HTTP route package — importing this module registers all TraceLens Desktop routes."""

from tracelens.server_routes import analysis_routes as _analysis_routes
from tracelens.server_routes import artifact_routes as _artifact_routes
from tracelens.server_routes import history_intel_routes as _history_intel_routes
from tracelens.server_routes import telemetry_routes as _telemetry_routes
from tracelens.server_routes import terminal_routes as _terminal_routes
from tracelens.server_routes import workspace_routes as _workspace_routes
from tracelens.server_routes.router import ApiError, RouteContext, dispatch_route, route

__all__ = [
    "ApiError",
    "RouteContext",
    "dispatch_route",
    "route",
    "_analysis_routes",
    "_artifact_routes",
    "_history_intel_routes",
    "_telemetry_routes",
    "_terminal_routes",
    "_workspace_routes",
]
