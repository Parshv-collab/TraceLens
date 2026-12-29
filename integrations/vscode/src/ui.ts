import * as path from "path";
import * as vscode from "vscode";
import { CONTROL_CHAR_RE } from "./cli";
import type { FindingSeverity, NormalizedFinding } from "./types";

export function resolveSafeFileUri(workspaceRoot: string, relOrAbs: string): vscode.Uri | undefined {
  if (!relOrAbs || CONTROL_CHAR_RE.test(relOrAbs)) return undefined;
  const rootResolved = path.resolve(workspaceRoot);
  const candidate = path.isAbsolute(relOrAbs) ? path.resolve(relOrAbs) : path.resolve(rootResolved, relOrAbs);
  const rel = path.relative(rootResolved, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return undefined;
  return vscode.Uri.file(candidate);
}

export class FindingTreeItem extends vscode.TreeItem {
  constructor(
    public readonly finding: NormalizedFinding,
    workspaceRoot?: string,
  ) {
    super(finding.title, vscode.TreeItemCollapsibleState.None);
    this.description = finding.file ? `${finding.file}:${finding.line}` : finding.badge || finding.source;
    this.tooltip = `${finding.title}\n${finding.summary}`;
    this.contextValue = finding.source;
    this.iconPath = new vscode.ThemeIcon(
      finding.severity === "error" ? "error" : finding.severity === "warning" ? "warning" : "info",
    );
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
    return element ? [] : this.findings.map((f) => new FindingTreeItem(f, this.workspaceRoot));
  }
}

function toVscodeSeverity(sev: FindingSeverity): vscode.DiagnosticSeverity {
  if (sev === "error") return vscode.DiagnosticSeverity.Error;
  return sev === "warning" ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
}

export function publishDiagnostics(
  collection: vscode.DiagnosticCollection,
  workspaceRoot: string,
  findings: NormalizedFinding[],
): void {
  collection.clear();
  const byUri = new Map<string, { uri: vscode.Uri; diags: vscode.Diagnostic[] }>();
  for (const f of findings) {
    if (!f.file) continue;
    const uri = resolveSafeFileUri(workspaceRoot, f.file);
    if (!uri) continue;
    const lineIdx = Math.max(0, f.line - 1);
    const range = new vscode.Range(new vscode.Position(lineIdx, 0), new vscode.Position(lineIdx, 120));
    const diag = new vscode.Diagnostic(range, `${f.title}: ${f.summary}`, toVscodeSeverity(f.severity));
    diag.source = "TraceLens";
    diag.code = f.id;
    const key = uri.toString();
    const bucket = byUri.get(key);
    if (bucket) bucket.diags.push(diag);
    else byUri.set(key, { uri, diags: [diag] });
  }
  for (const { uri, diags } of byUri.values()) collection.set(uri, diags);
}
