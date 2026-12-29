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
