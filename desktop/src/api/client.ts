export interface BackendHandshake {
  port: number;
  host: string;
  token: string;
  pid?: number;
  version?: string;
}

export interface ConnectionConfig {
  baseUrl: string;
  token: string;
  source?: "tauri" | "manual" | "proxy";
}

export interface HealthResponse {
  status: string;
  version: string;
}

export interface MonitorStatus {
  running: boolean;
  interval_s: number;
  poll_count: number;
  last_poll_at: string | null;
  last_error: string | null;
  watched_projects: number;
  allow_execution: boolean;
}

export interface ProjectRecord {
  project_id: string;
  name: string;
  repo_path: string;
  src_dir: string;
  tests_dir: string;
  created_at: string;
  last_opened_at: string;
  config: Record<string, unknown>;
}

export interface InvestigationSummary {
  investigation_id: string;
  project_id: string | null;
  base_rev: string | null;
  head_rev: string | null;
  report_sha256: string;
  status: string;
  created_at: string;
  findings_count: number;
  contradictions_count: number;
  classification_summary: Record<string, unknown>;
}

export interface ActivityRecord {
  activity_id: string;
  project_id: string | null;
  op_name: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  summary: string;
  details: Record<string, unknown>;
}

export interface ReportRecord {
  report_id: string;
  investigation_id: string | null;
  project_id: string | null;
  format: string;
  file_path: string;
  sha256: string;
  created_at: string;
}

export interface OverviewResponse {
  counts: {
    projects_count: number;
    investigations_count: number;
    activities_count: number;
    reports_count: number;
    drift_snapshots_count: number;
  };
  recent_projects: ProjectRecord[];
  recent_investigations: InvestigationSummary[];
  recent_activities: ActivityRecord[];
  recent_reports: ReportRecord[];
  monitor: MonitorStatus;
  version: string;
}

export interface SemanticVerdictPayload {
  expr_old: string;
  expr_new: string;
  status: string;
  reason?: string;
  solver_backend?: string;
  verified_witness?: Record<string, unknown> | null;
  replay_outcome?: Record<string, unknown> | null;
  assumptions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface RefactorVerifyItem {
  file: string;
  function: string;
  classification: string;
  verdict: SemanticVerdictPayload;
}

export interface PRAnalysisPayload {
  repo_root: string;
  base_rev: string;
  head_rev: string;
  investigation_id: string;
  report_sha256: string;
  findings_count: number;
  contradictions_count: number;
  classification_summary: Record<string, unknown>;
  predictive_impact: Record<string, unknown>;
  dependency_report: Record<string, unknown>;
  intent_assessments: Array<Record<string, unknown>>;
  sarif_summary: Record<string, unknown>;
  sarif: Record<string, unknown>;
  investigation: Record<string, unknown>;
  limitations?: string[];
}

export interface CapsuleExportResponse {
  capsule_id: string;
  capsule_sha256: string;
  output_path?: string;
  [key: string]: unknown;
}

export interface CapsuleReplayResponse {
  capsule_id?: string;
  integrity_ok: boolean;
  schema_ok: boolean;
  all_witnesses_confirmed?: boolean;
  witnesses_replayed?: number;
  witness_checks?: Array<Record<string, unknown>>;
  test_execution?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface MutationSummary {
  total?: number;
  killed?: number;
  survived?: number;
  assertion_killed_score?: number;
  [key: string]: unknown;
}

export interface MutationRunResponse {
  summary: MutationSummary;
  results: Array<Record<string, unknown>>;
}

export interface SynthTestsResponse {
  tests: Array<Record<string, unknown>>;
  rendered: string;
  count: number;
  verified_count: number;
  out_path: string | null;
}

export interface FlakyTestFinding {
  nodeid: string;
  file: string | null;
  pass_count: number;
  fail_count: number;
  flaky: boolean;
  duration_stddev_ms: number;
  root_causes: string[];
  evidence: string[];
  quarantine_recommended: boolean;
}

export interface FlakinessReportPayload {
  project_dir: string;
  runs_executed: number;
  static_only: boolean;
  findings: FlakyTestFinding[];
  static_hints: Array<Record<string, unknown>>;
  limitations: string[];
}

export interface DriftAlertPayload {
  alert_id: string;
  metric: string;
  severity: string;
  baseline_value: unknown;
  current_value: unknown;
  delta: unknown;
  summary: string;
}

export interface DriftReportPayload {
  project_dir: string;
  baseline_label: string;
  runs_compared: number;
  regression_probability: number;
  alerts: DriftAlertPayload[];
  domain_diffs: Record<string, unknown>;
  caveats: string[];
  [key: string]: unknown;
}

export interface DependencySpecPayload {
  name: string;
  spec: string;
  source: string;
  installed_version: string | null;
}

export interface DependencyRiskPayload {
  package: string;
  risk_kind: string;
  severity: string;
  summary: string;
  old_spec?: string | null;
  new_spec?: string | null;
  impacted_files?: string[];
  impacted_symbols?: string[];
}

export interface DependencyReportPayload {
  project_dir: string;
  dependencies: DependencySpecPayload[];
  findings: DependencyRiskPayload[];
  unused_or_missing: string[];
  offline_mode: boolean;
  limitations: string[];
}

export interface RiskFactorPayload {
  name: string;
  score: number;
  weight: number;
  detail: string;
}

export interface SymbolRiskScorePayload {
  symbol: string;
  file: string;
  lineno: number;
  score: number;
  risk_tier: string;
  factors: RiskFactorPayload[];
  affected_tests: string[];
}

export interface PredictiveImpactPayload {
  repo_root: string;
  base_rev: string;
  head_rev: string;
  file_scores: Array<Record<string, unknown>>;
  symbol_scores: SymbolRiskScorePayload[];
  recommended_actions: string[];
  limitations: string[];
}

export interface TerminalExecResponse {
  returncode: number;
  stdout: string;
  stderr: string;
  parsed_json: unknown;
  args: string[];
  cwd: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly details: unknown;

  constructor(status: number, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

interface TauriInternals {
  invoke?: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
    __TAURI__?: {
      core?: TauriInternals;
    };
  }
}

const STORAGE_KEY = "tracelens.desktop.connection";

let connectionState: ConnectionConfig = {
  baseUrl: "",
  token: "",
  source: "proxy",
};

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

export function setConnection(cfg: Partial<ConnectionConfig>): ConnectionConfig {
  connectionState = {
    baseUrl: cfg.baseUrl !== undefined ? normalizeBaseUrl(cfg.baseUrl) : connectionState.baseUrl,
    token: cfg.token !== undefined ? cfg.token.trim() : connectionState.token,
    source: cfg.source ?? connectionState.source,
  };
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(connectionState));
    }
  } catch {
    // Ignore storage unavailability in restricted contexts
  }
  return { ...connectionState };
}

export function getConnection(): ConnectionConfig {
  return { ...connectionState };
}

export function clearConnection(): void {
  connectionState = { baseUrl: "", token: "", source: "proxy" };
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Ignore
  }
}

export async function initConnectionFromRuntime(): Promise<ConnectionConfig> {
  const tauriInvoke =
    typeof window !== "undefined"
      ? window.__TAURI_INTERNALS__?.invoke ?? window.__TAURI__?.core?.invoke
      : undefined;

  if (typeof tauriInvoke === "function") {
    try {
      const hs = await tauriInvoke<BackendHandshake>("get_backend_handshake");
      if (hs && hs.host && hs.port && hs.token) {
        return setConnection({
          baseUrl: `http://${hs.host}:${hs.port}`,
          token: hs.token,
          source: "tauri",
        });
      }
    } catch {
      // Fall through to saved/env connection if Tauri invoke is not active
    }
  }

  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<ConnectionConfig>;
        if (typeof parsed.baseUrl === "string" || typeof parsed.token === "string") {
          return setConnection({
            baseUrl: parsed.baseUrl ?? "",
            token: parsed.token ?? "",
            source: parsed.source ?? "manual",
          });
        }
      }
    }
  } catch {
    // Ignore corrupt local storage
  }

  return getConnection();
}

export async function request<T>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  body?: unknown,
): Promise<T> {
  const { baseUrl, token } = connectionState;
  const headers: Record<string, string> = {};
  if (path.startsWith("/api/v1/") && token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
  }

  if (!res.ok) {
    const errObj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    const msg =
      (errObj && typeof errObj.error === "string" && errObj.error) ||
      (errObj && typeof errObj.message === "string" && errObj.message) ||
      res.statusText ||
      `HTTP ${res.status}`;
    throw new ApiError(res.status, msg, parsed);
  }

  return parsed as T;
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v) !== "") {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export const apiClient = {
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
  }) =>
    request<{ items: RefactorVerifyItem[]; results: RefactorVerifyItem[] }>(
      "POST",
      "/api/v1/analysis/verify-refactor",
      payload,
    ),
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

  runtimeRecord: (payload: {
    project_id?: string;
    project?: string;
    entry?: string;
    env?: string[] | Record<string, string>;
    timeout?: number;
    target_args?: string[];
  }) => request<Record<string, unknown>>("POST", "/api/v1/runtime/record", payload),
  runtimeHistory: (payload: { project_id?: string; project?: string }) =>
    request<{ runs: Array<Record<string, unknown>> }>("POST", "/api/v1/runtime/history", payload),
  runtimeCompare: (payload: {
    project_id?: string;
    project?: string;
    prev?: string;
    curr?: string;
  }) => request<Record<string, unknown>>("POST", "/api/v1/runtime/compare", payload),
  runtimeDrift: (payload: {
    project_id?: string;
    project?: string;
    baseline?: string;
    capture_baseline?: boolean;
    window?: number;
  }) => request<DriftReportPayload>("POST", "/api/v1/runtime/drift", payload),

  mutationRun: (payload: {
    project_id?: string;
    project?: string;
    src?: string;
    tests?: string;
    base?: string;
    use_all?: boolean;
    jobs?: number;
    min_score?: number | null;
    semantic?: boolean;
    runner?: string;
  }) => request<MutationRunResponse>("POST", "/api/v1/mutation/run", payload),
  synthTests: (payload: {
    project_id?: string;
    project?: string;
    src?: string;
    tests?: string;
    base?: string;
    use_all?: boolean;
    framework?: string;
    out?: string;
  }) => request<SynthTestsResponse>("POST", "/api/v1/mutation/synth-tests", payload),
  analyzeFlakiness: (payload: {
    project_id?: string;
    project?: string;
    tests?: string;
    runs?: number;
    runner?: string;
    static_only?: boolean;
    test_filter?: string;
  }) => request<FlakinessReportPayload>("POST", "/api/v1/mutation/flakiness", payload),

  historyDiff: (payload: {
    project_id?: string;
    repo?: string;
    base: string;
    head?: string;
    src?: string;
  }) => request<Record<string, unknown>>("POST", "/api/v1/history/diff", payload),
  historyBisect: (payload: {
    project_id?: string;
    repo?: string;
    good_rev: string;
    bad_rev: string;
    file: string;
    func: string;
  }) => request<Record<string, unknown>>("POST", "/api/v1/history/bisect", payload),

  analyzeDependencies: (payload: {
    project_id?: string;
    project?: string;
    base?: string;
    head?: string;
    src?: string;
  }) => request<DependencyReportPayload>("POST", "/api/v1/dependencies/analyze", payload),
  analyzeImpact: (payload: {
    project_id?: string;
    repo?: string;
    base?: string;
    head?: string;
    src?: string;
    max_commits?: number;
    top?: number;
  }) => request<PredictiveImpactPayload>("POST", "/api/v1/impact/analyze", payload),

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
