export type FindingSeverity = "error" | "warning" | "info";

export interface NormalizedFinding {
  id: string;
  source: "investigate" | "impact" | "pr-analyze";
  severity: FindingSeverity;
  title: string;
  summary: string;
  file?: string;
  line: number;
  badge?: string;
}

export interface TraceLensCliConfig {
  executablePath: string;
  baseRevision: string;
  headRevision: string;
  srcDir: string;
}

export interface RawCorrelatedFinding {
  finding_id?: unknown;
  evidence_kind?: unknown;
  title?: unknown;
  summary?: unknown;
  file?: unknown;
  lineno?: unknown;
}

export interface RawIntentAssessment {
  symbol?: unknown;
  file?: unknown;
  semantic_status?: unknown;
  classification?: unknown;
  explanation?: unknown;
}

export interface RawSymbolScore {
  symbol?: unknown;
  file?: unknown;
  lineno?: unknown;
  score?: unknown;
  risk_tier?: unknown;
  affected_tests?: unknown;
}

export interface RawDependencyFinding {
  package?: unknown;
  risk_kind?: unknown;
  severity?: unknown;
  summary?: unknown;
  impacted_files?: unknown;
}

export interface RawInvestigationPayload {
  investigation_id?: unknown;
  correlated_report?: { findings?: unknown };
  intent_assessments?: unknown;
  impact_analysis?: { predictive_impact?: { symbol_scores?: unknown } };
}

export interface RawImpactPayload {
  symbol_scores?: unknown;
}

export interface RawPrAnalyzePayload {
  investigation?: RawInvestigationPayload;
  impact?: RawImpactPayload;
  predictive_impact?: RawImpactPayload;
  dependencies?: { findings?: unknown };
  dependency_report?: { findings?: unknown };
}
