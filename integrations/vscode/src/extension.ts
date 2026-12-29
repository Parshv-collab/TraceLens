import * as vscode from "vscode";
import { execTraceLensJson } from "./cli";
import { CommandSpec, TRACELENS_COMMANDS } from "./commands";
import type { TraceLensCliConfig } from "./types";
import { publishDiagnostics, TraceLensFindingsProvider } from "./ui";

export type { FindingSeverity, NormalizedFinding, TraceLensCliConfig } from "./types";
export {
  buildImpactArgs,
  buildInvestigateArgs,
  buildPrAnalyzeArgs,
  execTraceLensJson,
  validateCliToken,
} from "./cli";
export {
  parseImpactFindings,
  parseInvestigationFindings,
  parsePrAnalyzeFindings,
} from "./parsers";
export { FindingTreeItem, TraceLensFindingsProvider } from "./ui";
export { TRACELENS_COMMANDS } from "./commands";

function getWorkspaceRoot(): string | undefined {
  const folders = vscode.workspace.workspaceFolders;
  return folders && folders.length > 0 ? folders[0].uri.fsPath : undefined;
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

async function runAndPublish(
  spec: CommandSpec,
  output: vscode.OutputChannel,
  diagnostics: vscode.DiagnosticCollection,
  treeProvider: TraceLensFindingsProvider,
): Promise<void> {
  const workspaceRoot = getWorkspaceRoot();
  if (!workspaceRoot) {
    void vscode.window.showWarningMessage("TraceLens requires an open workspace folder.");
    return;
  }
  const cfg = readConfig();
  try {
    const args = spec.buildArgs(workspaceRoot, cfg);
    output.appendLine(`[TraceLens] Running: ${cfg.executablePath} ${args.join(" ")}`);
    const payload = await execTraceLensJson(cfg.executablePath, args, workspaceRoot);
    const findings = spec.parse(payload);
    publishDiagnostics(diagnostics, workspaceRoot, findings);
    treeProvider.update(findings, workspaceRoot);
    output.appendLine(`[TraceLens] ${spec.label} complete: ${findings.length} finding(s).`);
    void vscode.window.showInformationMessage(`TraceLens ${spec.label}: ${findings.length} finding(s) published.`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    output.appendLine(`[TraceLens] Error: ${message}`);
    void vscode.window.showErrorMessage(`TraceLens ${spec.label} failed: ${message}`);
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("TraceLens");
  const diagnostics = vscode.languages.createDiagnosticCollection("tracelens");
  const treeProvider = new TraceLensFindingsProvider();
  const treeView = vscode.window.createTreeView("tracelensFindings", {
    treeDataProvider: treeProvider,
    showCollapseAll: false,
  });

  const cmdDisposables = TRACELENS_COMMANDS.map((spec) =>
    vscode.commands.registerCommand(spec.id, () =>
      runAndPublish(spec, output, diagnostics, treeProvider),
    ),
  );
  context.subscriptions.push(output, diagnostics, treeView, ...cmdDisposables);
}

export function deactivate(): void {
  // Subscriptions are disposed automatically by VS Code.
}
