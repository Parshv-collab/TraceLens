import * as cp from "child_process";
import * as path from "path";
import * as vscode from "vscode";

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

interface RawCorrelatedFinding {
  finding_id?: unknown;
  evidence_kind?: unknown;
  title?: unknown;
  summary?: unknown;
  file?: unknown;
  lineno?: unknown;
}

interface RawIntentAssessment {
  symbol?: unknown;
  file?: unknown;
  semantic_status?: unknown;
  classification?: unknown;
  explanation?: unknown;
}

interface RawSymbolScore {
  symbol?: unknown;
  file?: unknown;
  lineno?: unknown;
  score?: unknown;
  risk_tier?: unknown;
  affected_tests?: unknown;
}

interface RawDependencyFinding {
  package?: unknown;
  risk_kind?: unknown;
  severity?: unknown;
  summary?: unknown;
  impacted_files?: unknown;
}

interface RawInvestigationPayload {
  investigation_id?: unknown;
  correlated_report?: {
    findings?: unknown;
  };
  intent_assessments?: unknown;
  impact_analysis?: {
    predictive_impact?: {
      symbol_scores?: unknown;
    };
  };
}

interface RawImpactPayload {
  symbol_scores?: unknown;
}

interface RawPrAnalyzePayload {
  investigation?: RawInvestigationPayload;
  impact?: RawImpactPayload;
  predictive_impact?: RawImpactPayload;
  dependencies?: {
    findings?: unknown;
  };
  dependency_report?: {
    findings?: unknown;
  };
}

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function validateCliToken(value: string, fieldName: string, allowLeadingDash = false): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  if (CONTROL_CHAR_RE.test(value)) {
    throw new Error(`${fieldName} contains forbidden control characters`);
  }
  if (!allowLeadingDash && value.startsWith("-")) {
    throw new Error(`${fieldName} must not start with '-'`);
  }
  return value;
}

export function buildInvestigateArgs(
  workspaceRoot: string,
  config: Pick<TraceLensCliConfig, "headRevision" | "srcDir">
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["investigate", root, "--read-only", "--head", head, "--src", src, "--json"];
}

export function buildImpactArgs(
  workspaceRoot: string,
  config: Pick<TraceLensCliConfig, "baseRevision" | "headRevision" | "srcDir">
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const base = validateCliToken(config.baseRevision || "HEAD~1", "baseRevision", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["impact", root, "--base", base, "--head", head, "--src", src, "--json"];
}

export function buildPrAnalyzeArgs(
  workspaceRoot: string,
  config: Pick<TraceLensCliConfig, "baseRevision" | "headRevision" | "srcDir">
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const base = validateCliToken(config.baseRevision || "HEAD~1", "baseRevision", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["pr-analyze", root, "--base", base, "--head", head, "--src", src, "--json"];
}

function asLineNumber(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 1) {
    return Math.floor(raw);
  }
  return 1;
}

function asString(raw: unknown, fallback = ""): string {
  return typeof raw === "string" ? raw : fallback;
}

function mapEvidenceKindSeverity(kind: string): FindingSeverity {
  if (kind === "RECOMMENDATION") {
    return "error";
  }
  if (kind === "VERIFIED_OBSERVATION") {
    return "warning";
  }
  return "info";
}

function mapRiskTierSeverity(tier: string): FindingSeverity {
  const lower = tier.toLowerCase();
  if (lower === "critical" || lower === "high") {
    return "error";
  }
  if (lower === "medium") {
    return "warning";
  }
  return "info";
}

function mapDepSeverity(sev: string): FindingSeverity {
  const lower = sev.toLowerCase();
  if (lower === "critical" || lower === "high" || lower === "error") {
    return "error";
  }
  if (lower === "medium" || lower === "warning") {
    return "warning";
  }
  return "info";
}

export function parseInvestigationFindings(
  payload: RawInvestigationPayload,
  source: "investigate" | "pr-analyze" = "investigate"
): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  const rawFindings = Array.isArray(payload.correlated_report?.findings)
    ? (payload.correlated_report?.findings as RawCorrelatedFinding[])
    : [];

  for (let i = 0; i < rawFindings.length; i++) {
    const f = rawFindings[i];
    const kind = asString(f.evidence_kind, "HYPOTHESIS");
    const file = asString(f.file) || undefined;
    out.push({
      id: asString(f.finding_id, `INV-${i + 1}`),
      source,
      severity: mapEvidenceKindSeverity(kind),
      title: asString(f.title, "TraceLens Finding"),
      summary: asString(f.summary),
      file,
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
    if (cls !== "POTENTIAL_UNINTENDED_REGRESSION" && cls !== "REQUIREMENT_CONFLICT") {
      continue;
    }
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
  source: "impact" | "pr-analyze" = "impact"
): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  const scores = Array.isArray(payload.symbol_scores)
    ? (payload.symbol_scores as RawSymbolScore[])
    : [];

  for (let i = 0; i < scores.length; i++) {
    const s = scores[i];
    const tier = asString(s.risk_tier, "low");
    const score = typeof s.score === "number" ? s.score.toFixed(1) : "0.0";
    const sym = asString(s.symbol, "unknown");
    const tests = Array.isArray(s.affected_tests) ? s.affected_tests.length : 0;
    out.push({
      id: `IMPACT-${i + 1}`,
      source,
      severity: mapRiskTierSeverity(tier),
      title: `[${tier.toUpperCase()} ${score}] ${sym}`,
      summary: `Predictive change-impact score ${score}/100 (${tests} affected test(s))`,
      file: asString(s.file) || undefined,
      line: asLineNumber(s.lineno),
      badge: tier,
    });
  }
  return out;
}

export function parsePrAnalyzeFindings(payload: RawPrAnalyzePayload): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  if (payload.investigation) {
    out.push(...parseInvestigationFindings(payload.investigation, "pr-analyze"));
  }
  const impactPayload = payload.predictive_impact ?? payload.impact;
  if (impactPayload) {
    out.push(...parseImpactFindings(impactPayload, "pr-analyze"));
  }
  const depPayload = payload.dependency_report ?? payload.dependencies;
  const depFindings = Array.isArray(depPayload?.findings)
    ? (depPayload.findings as RawDependencyFinding[])
    : [];
  for (let i = 0; i < depFindings.length; i++) {
    const df = depFindings[i];
    const pkg = asString(df.package, "dependency");
    const kind = asString(df.risk_kind, "risk");
    const sev = asString(df.severity, "warning");
    const files = Array.isArray(df.impacted_files) ? df.impacted_files : [];
    const firstFile = typeof files[0] === "string" ? files[0] : undefined;
    out.push({
      id: `DEP-${i + 1}`,
      source: "pr-analyze",
      severity: mapDepSeverity(sev),
      title: `[DEP:${kind}] ${pkg}`,
      summary: asString(df.summary),
      file: firstFile,
      line: 1,
      badge: kind,
    });
  }
  return out;
}

export function execTraceLensJson(
  executable: string,
  args: string[],
  cwd: string
): Promise<unknown> {
  const execBin = validateCliToken(executable, "executablePath", false);
  const safeCwd = validateCliToken(cwd, "cwd", false);

  return new Promise((resolve, reject) => {
    cp.execFile(
      execBin,
      args,
      {
        cwd: safeCwd,
        shell: false,
        maxBuffer: 10 * 1024 * 1024,
        timeout: 120_000,
      },
      (err, stdout, stderr) => {
        if (err) {
          const detail = stderr?.trim() || err.message;
          reject(new Error(`TraceLens CLI failed: ${detail}`));
          return;
        }
        try {
          resolve(JSON.parse(stdout));
        } catch (parseErr) {
          const msg = parseErr instanceof Error ? parseErr.message : String(parseErr);
          reject(new Error(`Failed to parse TraceLens JSON output: ${msg}`));
        }
      }
    );
  });
}

function resolveSafeFileUri(workspaceRoot: string, relOrAbs: string): vscode.Uri | undefined {
  if (!relOrAbs || CONTROL_CHAR_RE.test(relOrAbs)) {
    return undefined;
  }
  const rootResolved = path.resolve(workspaceRoot);
  const candidate = path.isAbsolute(relOrAbs)
    ? path.resolve(relOrAbs)
    : path.resolve(rootResolved, relOrAbs);
  const rel = path.relative(rootResolved, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  return vscode.Uri.file(candidate);
}

export class FindingTreeItem extends vscode.TreeItem {
  constructor(
    public readonly finding: NormalizedFinding,
    workspaceRoot?: string
  ) {
    super(finding.title, vscode.TreeItemCollapsibleState.None);
    this.description = finding.file ? `${finding.file}:${finding.line}` : finding.badge || finding.source;
    this.tooltip = `${finding.title}\n${finding.summary}`;
    this.contextValue = finding.source;

    if (finding.severity === "error") {
      this.iconPath = new vscode.ThemeIcon("error");
    } else if (finding.severity === "warning") {
      this.iconPath = new vscode.ThemeIcon("warning");
    } else {
      this.iconPath = new vscode.ThemeIcon("info");
    }

    if (finding.file && workspaceRoot) {
      const targetUri = resolveSafeFileUri(workspaceRoot, finding.file);
      if (targetUri) {
        const zeroLine = Math.max(0, finding.line - 1);
        this.command = {
          command: "vscode.open",
          title: "Open Finding Location",
          arguments: [targetUri, { selection: new vscode.Range(zeroLine, 0, zeroLine, 0) }],
        };
      }
    }
  }
}

export class TraceLensFindingsProvider implements vscode.TreeDataProvider<FindingTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<FindingTreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private findings: NormalizedFinding[] = [];
  private workspaceRoot: string | undefined;

  update(findings: NormalizedFinding[], workspaceRoot?: string): void {
    this.findings = findings;
    this.workspaceRoot = workspaceRoot;
    this._onDidChangeTreeData.fire();
  }

  getTreeItem(element: FindingTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: FindingTreeItem): FindingTreeItem[] {
    if (element) {
      return [];
    }
    return this.findings.map((f) => new FindingTreeItem(f, this.workspaceRoot));
  }
}

function toVscodeSeverity(sev: FindingSeverity): vscode.DiagnosticSeverity {
  if (sev === "error") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (sev === "warning") {
    return vscode.DiagnosticSeverity.Warning;
  }
  return vscode.DiagnosticSeverity.Information;
}

function publishDiagnostics(
  collection: vscode.DiagnosticCollection,
  workspaceRoot: string,
  findings: NormalizedFinding[]
): void {
  collection.clear();
  const byUri = new Map<string, { uri: vscode.Uri; diags: vscode.Diagnostic[] }>();

  for (const f of findings) {
    if (!f.file) {
      continue;
    }
    const uri = resolveSafeFileUri(workspaceRoot, f.file);
    if (!uri) {
      continue;
    }
    const lineIdx = Math.max(0, f.line - 1);
    const range = new vscode.Range(new vscode.Position(lineIdx, 0), new vscode.Position(lineIdx, 120));
    const diag = new vscode.Diagnostic(range, `${f.title}: ${f.summary}`, toVscodeSeverity(f.severity));
    diag.source = "TraceLens";
    diag.code = f.id;

    const key = uri.toString();
    const bucket = byUri.get(key);
    if (bucket) {
      bucket.diags.push(diag);
    } else {
      byUri.set(key, { uri, diags: [diag] });
    }
  }

  for (const { uri, diags } of byUri.values()) {
    collection.set(uri, diags);
  }
}

function getWorkspaceRoot(): string | undefined {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    return undefined;
  }
  return folders[0].uri.fsPath;
}

function readConfig(): TraceLensCliConfig {
  const cfg = vscode.workspace.getConfiguration("tracelens");
  return {
    executablePath: cfg.get<string>("executablePath", "tracelens"),
    baseRevision: cfg.get<string>("baseRevision", "HEAD~1"),
    headRevision: cfg.get<string>("headRevision", "HEAD"),
    srcDir: cfg.get<string>("srcDir", "."),
  };
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("TraceLens");
  const diagnostics = vscode.languages.createDiagnosticCollection("tracelens");
  const treeProvider = new TraceLensFindingsProvider();
  const treeView = vscode.window.createTreeView("tracelensFindings", {
    treeDataProvider: treeProvider,
    showCollapseAll: false,
  });

  const runAndPublish = async (
    label: string,
    argsBuilder: (root: string, cfg: TraceLensCliConfig) => string[],
    parser: (payload: unknown) => NormalizedFinding[]
  ): Promise<void> => {
    const workspaceRoot = getWorkspaceRoot();
    if (!workspaceRoot) {
      void vscode.window.showWarningMessage("TraceLens requires an open workspace folder.");
      return;
    }

    const cfg = readConfig();
    try {
      const args = argsBuilder(workspaceRoot, cfg);
      output.appendLine(`[TraceLens] Running: ${cfg.executablePath} ${args.join(" ")}`);
      const payload = await execTraceLensJson(cfg.executablePath, args, workspaceRoot);
      const findings = parser(payload);
      publishDiagnostics(diagnostics, workspaceRoot, findings);
      treeProvider.update(findings, workspaceRoot);
      output.appendLine(`[TraceLens] ${label} complete: ${findings.length} finding(s).`);
      void vscode.window.showInformationMessage(
        `TraceLens ${label}: ${findings.length} finding(s) published.`
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      output.appendLine(`[TraceLens] Error: ${message}`);
      void vscode.window.showErrorMessage(`TraceLens ${label} failed: ${message}`);
    }
  };

  const cmdInvestigate = vscode.commands.registerCommand("tracelens.investigate", () =>
    runAndPublish("Investigation", buildInvestigateArgs, (raw) =>
      parseInvestigationFindings((raw || {}) as RawInvestigationPayload, "investigate")
    )
  );

  const cmdImpact = vscode.commands.registerCommand("tracelens.impact", () =>
    runAndPublish("Predictive Impact", buildImpactArgs, (raw) =>
      parseImpactFindings((raw || {}) as RawImpactPayload, "impact")
    )
  );

  const cmdPrAnalyze = vscode.commands.registerCommand("tracelens.prAnalyze", () =>
    runAndPublish("PR Analysis", buildPrAnalyzeArgs, (raw) =>
      parsePrAnalyzeFindings((raw || {}) as RawPrAnalyzePayload)
    )
  );

  context.subscriptions.push(output, diagnostics, treeView, cmdInvestigate, cmdImpact, cmdPrAnalyze);
}

export function deactivate(): void {
  // Subscriptions are disposed automatically by VS Code.
}
