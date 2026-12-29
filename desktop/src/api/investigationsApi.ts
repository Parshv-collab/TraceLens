import { buildQuery, request } from "./http";
import type {
  CapsuleExportResponse,
  CapsuleReplayResponse,
  InvestigationSummary,
  PRAnalysisPayload,
  RefactorVerifyItem,
  SemanticVerdictPayload,
} from "./types";

export const investigationsApi = {
  listInvestigations: (projectId?: string, limit = 50) =>
    request<{ investigations: InvestigationSummary[] }>(
      "GET",
      `/api/v1/investigations${buildQuery({ project_id: projectId, limit })}`,
    ),
  getInvestigation: (investigationId: string) =>
    request<InvestigationSummary & { result: Record<string, unknown> }>(
      "GET",
      `/api/v1/investigations/${encodeURIComponent(investigationId)}`,
    ),
  runInvestigation: (payload: {
    project_id?: string;
    repo?: string;
    base?: string;
    head?: string;
    src?: string;
    tests?: string;
    entry?: string;
    intent?: string;
    read_only?: boolean;
    check_drift?: boolean;
    include_flakiness?: boolean;
    run_flakiness?: boolean;
    include_dependencies?: boolean;
    run_runtime?: boolean;
    run_mutation?: boolean;
    synth_tests?: boolean;
    bisect?: boolean;
    max_commits?: number;
    export_capsule_path?: string;
  }) => request<Record<string, unknown>>("POST", "/api/v1/investigations/run", payload),

  checkExpr: (payload: {
    expr_old: string;
    expr_new: string;
    types?: string[] | Record<string, string>;
    bounds?: [number, number] | null;
  }) => request<SemanticVerdictPayload>("POST", "/api/v1/analysis/check-expr", payload),
  verifyRefactor: (payload: {
    project_id?: string;
    repo?: string;
    base?: string;
    head?: string;
    src?: string;
  }) => request<{ items: RefactorVerifyItem[]; results: RefactorVerifyItem[] }>("POST", "/api/v1/analysis/verify-refactor", payload),
  mineDomains: (payload: { project_id?: string; project?: string; margin?: number }) =>
    request<Record<string, unknown>>("POST", "/api/v1/analysis/mine-domains", payload),
  analyzePr: (payload: {
    project_id?: string;
    repo?: string;
    base?: string;
    head?: string;
    src?: string;
    tests?: string;
    intent?: string;
    run_runtime?: boolean;
    run_mutation?: boolean;
    comment_out?: string;
    sarif?: string;
    post_github?: boolean;
    post_gitlab?: boolean;
  }) => request<PRAnalysisPayload>("POST", "/api/v1/analysis/pr", payload),

  exportCapsule: (payload: {
    investigation_id?: string;
    investigation_json_path?: string;
    out_path: string;
    base_rev?: string;
    head_rev?: string;
  }) => request<CapsuleExportResponse>("POST", "/api/v1/capsule/export", payload),
  replayCapsule: (payload: {
    capsule_path: string;
    authorize_exec?: boolean;
    repo_root?: string;
  }) => request<CapsuleReplayResponse>("POST", "/api/v1/capsule/replay", payload),
};
