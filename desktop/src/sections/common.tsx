import React from "react";
import { ApiError, MonitorStatus, ProjectRecord } from "../api/client";

export type SectionId =
  | "overview"
  | "projects"
  | "analysis"
  | "investigations"
  | "runtime"
  | "mutation"
  | "history"
  | "dependencies"
  | "impact"
  | "reports"
  | "activities"
  | "settings"
  | "terminal";

export interface SectionSharedProps {
  activeProject: ProjectRecord | null;
  projects: ProjectRecord[];
  onProjectsChanged: () => void | Promise<void>;
  onSelectProject: (project: ProjectRecord | null) => void;
  monitorStatus: MonitorStatus | null;
  onStartMonitor: (intervalS?: number) => Promise<void>;
  onStopMonitor: () => Promise<void>;
  onRefreshHealth: () => Promise<void>;
  onNavigate: (section: SectionId) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
}

export function formatApiError(err: unknown): string {
  if (err instanceof ApiError) {
    return `HTTP ${err.status}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}

export function buildRepoPayload(
  activeProject: ProjectRecord | null,
  manualPath: string,
): { project_id?: string; repo?: string } {
  const trimmed = manualPath.trim();
  if (trimmed) {
    if (activeProject && trimmed === activeProject.repo_path) {
      return { project_id: activeProject.project_id, repo: trimmed };
    }
    return { repo: trimmed };
  }
  if (activeProject) {
    return { project_id: activeProject.project_id, repo: activeProject.repo_path };
  }
  return {};
}

export function buildProjectPayload(
  activeProject: ProjectRecord | null,
  manualPath: string,
): { project_id?: string; project?: string } {
  const trimmed = manualPath.trim();
  if (trimmed) {
    if (activeProject && trimmed === activeProject.repo_path) {
      return { project_id: activeProject.project_id, project: trimmed };
    }
    return { project: trimmed };
  }
  if (activeProject) {
    return { project_id: activeProject.project_id, project: activeProject.repo_path };
  }
  return {};
}

export function ErrorBanner({ error, onDismiss }: { error: string | null; onDismiss?: () => void }) {
  if (!error) return null;
  return (
    <div className="tl-alert tl-alert-error" role="alert">
      <div className="tl-alert-body">
        <strong>Request Error:</strong> <span>{error}</span>
      </div>
      {onDismiss && (
        <button type="button" className="tl-btn tl-btn-ghost tl-btn-xs" onClick={onDismiss}>
          Dismiss
        </button>
      )}
    </div>
  );
}

export function StatusBadge({
  tone = "neutral",
  children,
}: {
  tone?: "neutral" | "ok" | "warn" | "danger" | "info";
  children: React.ReactNode;
}) {
  return <span className={`tl-badge tl-badge-${tone}`}>{children}</span>;
}

export function toneForStatus(status: string | undefined): "neutral" | "ok" | "warn" | "danger" | "info" {
  const s = String(status || "").toUpperCase();
  if (["OK", "EQUIVALENT", "COMPLETED", "INTENDED_CHANGE", "LOW", "KILLED"].includes(s)) return "ok";
  if (["DIFFERENT", "FAILED", "ERROR", "CRITICAL", "HIGH", "POTENTIAL_UNINTENDED_REGRESSION"].includes(s))
    return "danger";
  if (["UNKNOWN", "UNSUPPORTED", "MEDIUM", "REQUIREMENT_CONFLICT", "SURVIVED", "WARNING"].includes(s))
    return "warn";
  return "info";
}

export function JsonBlock({ title, data }: { title?: string; data: unknown }) {
  if (data === null || data === undefined) return null;
  return (
    <div className="tl-json-panel">
      {title && <div className="tl-json-title">{title}</div>}
      <pre className="tl-pre">{JSON.stringify(data, null, 2)}</pre>
    </div>
  );
}
