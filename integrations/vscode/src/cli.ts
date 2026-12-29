import * as cp from "child_process";
import type { TraceLensCliConfig } from "./types";

export const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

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
  config: Pick<TraceLensCliConfig, "headRevision" | "srcDir">,
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["investigate", root, "--read-only", "--head", head, "--src", src, "--json"];
}

export function buildImpactArgs(
  workspaceRoot: string,
  config: Pick<TraceLensCliConfig, "baseRevision" | "headRevision" | "srcDir">,
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const base = validateCliToken(config.baseRevision || "HEAD~1", "baseRevision", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["impact", root, "--base", base, "--head", head, "--src", src, "--json"];
}

export function buildPrAnalyzeArgs(
  workspaceRoot: string,
  config: Pick<TraceLensCliConfig, "baseRevision" | "headRevision" | "srcDir">,
): string[] {
  const root = validateCliToken(workspaceRoot, "workspaceRoot", false);
  const base = validateCliToken(config.baseRevision || "HEAD~1", "baseRevision", false);
  const head = validateCliToken(config.headRevision || "HEAD", "headRevision", false);
  const src = validateCliToken(config.srcDir || ".", "srcDir", false);
  return ["pr-analyze", root, "--base", base, "--head", head, "--src", src, "--json"];
}

export function execTraceLensJson(executable: string, args: string[], cwd: string): Promise<unknown> {
  const execBin = validateCliToken(executable, "executablePath", false);
  const safeCwd = validateCliToken(cwd, "cwd", false);

  return new Promise((resolve, reject) => {
    cp.execFile(
      execBin,
      args,
      { cwd: safeCwd, shell: false, maxBuffer: 10 * 1024 * 1024, timeout: 120_000 },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`TraceLens CLI failed: ${stderr?.trim() || err.message}`));
          return;
        }
        try {
          resolve(JSON.parse(stdout));
        } catch (parseErr) {
          reject(new Error(`Failed to parse TraceLens JSON output: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`));
        }
      },
    );
  });
}
