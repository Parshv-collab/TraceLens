import type {
  FindingSeverity,
  NormalizedFinding,
  RawCorrelatedFinding,
  RawDependencyFinding,
  RawImpactPayload,
  RawIntentAssessment,
  RawInvestigationPayload,
  RawPrAnalyzePayload,
  RawSymbolScore,
} from "./types";

function asLineNumber(raw: unknown): number {
  return typeof raw === "number" && Number.isFinite(raw) && raw >= 1 ? Math.floor(raw) : 1;
}

function asString(raw: unknown, fallback = ""): string {
  return typeof raw === "string" ? raw : fallback;
}

function mapEvidenceKindSeverity(kind: string): FindingSeverity {
  if (kind === "RECOMMENDATION") return "error";
  return kind === "VERIFIED_OBSERVATION" ? "warning" : "info";
}

function mapRiskTierSeverity(tier: string): FindingSeverity {
  const lower = tier.toLowerCase();
  if (lower === "critical" || lower === "high") return "error";
  return lower === "medium" ? "warning" : "info";
}

function mapDepSeverity(sev: string): FindingSeverity {
  const lower = sev.toLowerCase();
  if (lower === "critical" || lower === "high" || lower === "error") return "error";
  return lower === "medium" || lower === "warning" ? "warning" : "info";
}

export function parseInvestigationFindings(
  payload: RawInvestigationPayload,
  source: "investigate" | "pr-analyze" = "investigate",
): NormalizedFinding[] {
  if (!payload || typeof payload !== "object") return [];
  const out: NormalizedFinding[] = [];
  const rawFindings = Array.isArray(payload.correlated_report?.findings)
    ? (payload.correlated_report?.findings as RawCorrelatedFinding[])
    : [];
  for (let i = 0; i < rawFindings.length; i++) {
    const f = rawFindings[i];
    const kind = asString(f.evidence_kind, "HYPOTHESIS");
    out.push({
      id: asString(f.finding_id, `INV-${i + 1}`),
      source,
      severity: mapEvidenceKindSeverity(kind),
      title: asString(f.title, "TraceLens Finding"),
      summary: asString(f.summary),
      file: asString(f.file) || undefined,
      line: asLineNumber(f.lineno),
      badge: kind,
    });
  }
  const rawIntents = Array.isArray(payload.intent_assessments)
    ? (payload.intent_assessments as RawIntentAssessment[])
    : [];
  for (let i = 0; i < rawIntents.length; i++) {
    const ia = rawIntents[i];
    const cls = asString(ia.classification);
    if (cls !== "POTENTIAL_UNINTENDED_REGRESSION" && cls !== "REQUIREMENT_CONFLICT") continue;
    out.push({
      id: `INTENT-${i + 1}`,
      source,
      severity: cls === "POTENTIAL_UNINTENDED_REGRESSION" ? "error" : "warning",
      title: `[${cls}] ${asString(ia.symbol, "symbol")}`,
      summary: asString(ia.explanation),
      file: asString(ia.file) || undefined,
      line: 1,
      badge: cls,
    });
  }
  return out;
}

export function parseImpactFindings(
  payload: RawImpactPayload,
  source: "impact" | "pr-analyze" = "impact",
): NormalizedFinding[] {
  if (!payload || typeof payload !== "object") return [];
  const scores = Array.isArray(payload.symbol_scores) ? (payload.symbol_scores as RawSymbolScore[]) : [];
  return scores.map((s, i) => {
    const tier = asString(s.risk_tier, "low");
    const score = typeof s.score === "number" ? s.score.toFixed(1) : "0.0";
    const tests = Array.isArray(s.affected_tests) ? s.affected_tests.length : 0;
    return {
      id: `IMPACT-${i + 1}`,
      source,
      severity: mapRiskTierSeverity(tier),
      title: `[${tier.toUpperCase()} ${score}] ${asString(s.symbol, "unknown")}`,
      summary: `Predictive change-impact score ${score}/100 (${tests} affected test(s))`,
      file: asString(s.file) || undefined,
      line: asLineNumber(s.lineno),
      badge: tier,
    };
  });
}

export function parsePrAnalyzeFindings(payload: RawPrAnalyzePayload): NormalizedFinding[] {
  if (!payload || typeof payload !== "object") return [];
  const out: NormalizedFinding[] = [];
  if (payload.investigation) out.push(...parseInvestigationFindings(payload.investigation, "pr-analyze"));
  const impactPayload = payload.predictive_impact ?? payload.impact;
  if (impactPayload) out.push(...parseImpactFindings(impactPayload, "pr-analyze"));
  const depPayload = payload.dependency_report ?? payload.dependencies;
  const depFindings = Array.isArray(depPayload?.findings) ? (depPayload.findings as RawDependencyFinding[]) : [];
  for (let i = 0; i < depFindings.length; i++) {
    const df = depFindings[i];
    const kind = asString(df.risk_kind, "risk");
    const files = Array.isArray(df.impacted_files) ? df.impacted_files : [];
    out.push({
      id: `DEP-${i + 1}`,
      source: "pr-analyze",
      severity: mapDepSeverity(asString(df.severity, "warning")),
      title: `[DEP:${kind}] ${asString(df.package, "dependency")}`,
      summary: asString(df.summary),
      file: typeof files[0] === "string" ? files[0] : undefined,
      line: 1,
      badge: kind,
    });
  }
  return out;
}
