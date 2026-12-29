import { request } from "./http";
import type { HealthResponse, OverviewResponse, ProjectRecord } from "./types";

export const projectsApi = {
  health: () => request<HealthResponse>("GET", "/api/health"),
  getOverview: () => request<OverviewResponse>("GET", "/api/v1/overview"),
  listProjects: () => request<{ projects: ProjectRecord[] }>("GET", "/api/v1/projects"),
  registerProject: (payload: {
    name?: string;
    repo_path: string;
    src_dir?: string;
    tests_dir?: string;
    config?: Record<string, unknown>;
  }) => request<ProjectRecord>("POST", "/api/v1/projects", payload),
  deleteProject: (projectId: string) =>
    request<{ deleted: boolean; project_id: string }>(
      "DELETE",
      `/api/v1/projects/${encodeURIComponent(projectId)}`,
    ),
};
