import { FormEvent, useEffect, useState } from "react";
import { apiClient, TerminalExecResponse } from "../api/client";
import { ErrorBanner, formatApiError, JsonBlock, SectionSharedProps, StatusBadge } from "./common";

const PRESETS = [
  'check-expr "x >= 10" "x > 10" --type x=int --json',
  "impact . --base HEAD~1 --head HEAD --json",
  "deps . --json",
  "flakiness . --static-only --json",
  "investigate . --read-only --json",
];

export function TerminalSection({ activeProject }: SectionSharedProps) {
  const [command, setCommand] = useState(PRESETS[0]);
  const [cwd, setCwd] = useState(activeProject?.repo_path || "");
  const [timeoutS, setTimeoutS] = useState("30");
  const [result, setResult] = useState<TerminalExecResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setCwd(activeProject.repo_path);
    }
  }, [activeProject]);

  const handleExec = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.terminalExec({
        command: command.trim(),
        cwd: cwd.trim() || undefined,
        timeout: Number(timeoutS) || 30,
      });
      setResult(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Integrated Terminal">
      <div className="tl-section-header">
        <div>
          <h2>Integrated TraceLens Terminal</h2>
          <p className="tl-muted">
            Execute allowlisted <code className="tl-mono">tracelens</code> subcommands directly in child subprocesses (shell=False, secret-redacted).
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <div className="tl-presets">
          {PRESETS.map((preset) => (
            <button
              key={preset}
              type="button"
              className="tl-btn tl-btn-ghost tl-btn-xs tl-mono"
              onClick={() => setCommand(preset)}
            >
              {preset.split(" ")[0]}
            </button>
          ))}
        </div>

        <form className="tl-form-stack" onSubmit={(e) => void handleExec(e)}>
          <label className="tl-field">
            <span>TraceLens Command</span>
            <input
              className="tl-mono"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              placeholder='check-expr "x >= 10" "x > 10" --type x=int --json'
              required
            />
          </label>
          <div className="tl-form-row">
            <label className="tl-field">
              <span>Working Directory (cwd)</span>
              <input
                className="tl-mono"
                value={cwd}
                onChange={(e) => setCwd(e.target.value)}
                placeholder="/path/to/registered/repo"
              />
            </label>
            <label className="tl-field">
              <span>Timeout (s)</span>
              <input
                type="number"
                min={1}
                max={60}
                value={timeoutS}
                onChange={(e) => setTimeoutS(e.target.value)}
              />
            </label>
          </div>
          <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
            {busy ? "Executing..." : "Run Command"}
          </button>
        </form>
      </div>

      {result && (
        <div className="tl-card">
          <div className="tl-actions">
            <StatusBadge tone={result.returncode === 0 ? "ok" : "danger"}>
              Exit Code: {result.returncode}
            </StatusBadge>
            <span className="tl-mono tl-xs tl-muted">cwd: {result.cwd}</span>
            <span className="tl-mono tl-xs tl-muted">args: {result.args.join(" ")}</span>
          </div>
          {result.stdout && (
            <div className="tl-json-panel">
              <div className="tl-json-title">stdout</div>
              <pre className="tl-pre">{result.stdout}</pre>
            </div>
          )}
          {result.stderr && (
            <div className="tl-json-panel">
              <div className="tl-json-title">stderr</div>
              <pre className="tl-pre">{result.stderr}</pre>
            </div>
          )}
          {result.parsed_json !== null && result.parsed_json !== undefined && (
            <JsonBlock title="Parsed JSON Output" data={result.parsed_json} />
          )}
        </div>
      )}
    </section>
  );
}
