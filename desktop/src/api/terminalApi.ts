import { buildQuery, request } from "./http";
import type {
  ActivityRecord,
  MonitorStatus,
  ReportRecord,
  TerminalExecResponse,
} from "./types";

export const terminalApi = {
  listReports: (projectId?: string, investigationId?: string) =>
    request<{ reports: ReportRecord[] }>(
      "GET",
      `/api/v1/reports${buildQuery({ project_id: projectId, investigation_id: investigationId })}`,
    ),
  generateReport: (payload: {
    investigation_id: string;
    format: "html" | "pdf" | "sarif" | "json";
    out_path: string;
    project_id?: string;
  }) => request<ReportRecord>("POST", "/api/v1/reports/generate", payload),

  listActivities: (projectId?: string, opName?: string, limit = 100) =>
    request<{ activities: ActivityRecord[] }>(
      "GET",
      `/api/v1/activities${buildQuery({ project_id: projectId, op_name: opName, limit })}`,
    ),

  getSettings: () => request<{ settings: Record<string, unknown> }>("GET", "/api/v1/settings"),
  updateSettings: (settings: Record<string, unknown>) =>
    request<{ settings: Record<string, unknown> }>("PUT", "/api/v1/settings", { settings }),

  monitorStatus: () => request<MonitorStatus>("GET", "/api/v1/monitor/status"),
  monitorStart: (intervalS?: number) =>
    request<MonitorStatus>("POST", "/api/v1/monitor/start", intervalS !== undefined ? { interval_s: intervalS } : {}),
  monitorStop: () => request<MonitorStatus>("POST", "/api/v1/monitor/stop", {}),

  terminalExec: (payload: { command: string; cwd?: string; timeout?: number }) =>
    request<TerminalExecResponse>("POST", "/api/v1/terminal/exec", payload),
};
