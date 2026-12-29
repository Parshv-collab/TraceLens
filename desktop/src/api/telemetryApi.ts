import { request } from "./http";
import type {
  DependencyReportPayload,
  DriftReportPayload,
  FlakinessReportPayload,
  MutationRunResponse,
  PredictiveImpactPayload,
  SynthTestsResponse,
} from "./types";

export const telemetryApi = {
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
};
