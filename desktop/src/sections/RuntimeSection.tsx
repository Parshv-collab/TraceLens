import { FormEvent, useEffect, useState } from "react";
import { apiClient, DriftReportPayload } from "../api/client";
import {
  buildProjectPayload,
  ErrorBanner,
  formatApiError,
  JsonBlock,
  SectionSharedProps,
  StatusBadge,
  toneForStatus,
} from "./common";

export function RuntimeSection({ activeProject }: SectionSharedProps) {
  const [projectPath, setProjectPath] = useState(activeProject?.repo_path || "");
  const [entry, setEntry] = useState("");
  const [envText, setEnvText] = useState("");
  const [targetArgs, setTargetArgs] = useState("");
  const [timeoutS, setTimeoutS] = useState("30");

  const [runs, setRuns] = useState<Array<Record<string, unknown>>>([]);
  const [prevId, setPrevId] = useState("");
  const [currId, setCurrId] = useState("");
  const [compareRes, setCompareRes] = useState<Record<string, unknown> | null>(null);
  const [recordRes, setRecordRes] = useState<Record<string, unknown> | null>(null);

  const [baselineLabel, setBaselineLabel] = useState("default");
  const [driftWindow, setDriftWindow] = useState("5");
  const [driftRes, setDriftRes] = useState<DriftReportPayload | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setProjectPath(activeProject.repo_path);
    }
  }, [activeProject]);

  const handleRecord = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const env = envText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const args = targetArgs
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiClient.runtimeRecord({
        ...buildProjectPayload(activeProject, projectPath),
        entry: entry.trim() || undefined,
        env,
        timeout: Number(timeoutS) || 30,
        target_args: args,
      });
      setRecordRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleHistory = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.runtimeHistory(buildProjectPayload(activeProject, projectPath));
      setRuns(res.runs || []);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCompare = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.runtimeCompare({
        ...buildProjectPayload(activeProject, projectPath),
        prev: prevId.trim() || undefined,
        curr: currId.trim() || undefined,
      });
      setCompareRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDrift = async (captureBaseline: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.runtimeDrift({
        ...buildProjectPayload(activeProject, projectPath),
        baseline: baselineLabel.trim() || "default",
        capture_baseline: captureBaseline,
        window: Number(driftWindow) || 5,
      });
      setDriftRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Runtime">
      <div className="tl-section-header">
        <div>
          <h2>Runtime Tracing &amp; Behavioural Drift</h2>
          <p className="tl-muted">
            Record non-interactive isolated execution traces, compare runs, capture baselines, and detect behavioural drift.
          </p>
        </div>
        <button
          type="button"
          className="tl-btn tl-btn-secondary"
          onClick={() => void handleHistory()}
          disabled={busy}
        >
          Load Runtime History
        </button>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Record Trace (Non-Interactive)</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleRecord(e)}>
            <label className="tl-field">
              <span>Project Path</span>
              <input
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                placeholder="/path/to/project"
              />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Entrypoint</span>
                <input
                  value={entry}
                  onChange={(e) => setEntry(e.target.value)}
                  placeholder="app.py"
                />
              </label>
              <label className="tl-field">
                <span>Timeout (s)</span>
                <input
                  type="number"
                  min={1}
                  value={timeoutS}
                  onChange={(e) => setTimeoutS(e.target.value)}
                />
              </label>
            </div>
            <label className="tl-field">
              <span>Environment Overrides (KEY=VALUE, comma/newline)</span>
              <input value={envText} onChange={(e) => setEnvText(e.target.value)} placeholder="MODE=test" />
            </label>
            <label className="tl-field">
              <span>Target Arguments</span>
              <input value={targetArgs} onChange={(e) => setTargetArgs(e.target.value)} placeholder="--flag val" />
            </label>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              Record Runtime Trace
            </button>
          </form>
          {recordRes && <JsonBlock title="Recorded Execution" data={recordRes} />}
        </div>

        <div className="tl-card">
          <h3>Behavioural Drift Monitoring (C2)</h3>
          <div className="tl-form-stack">
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Baseline Label</span>
                <input value={baselineLabel} onChange={(e) => setBaselineLabel(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>Window Size</span>
                <input
                  type="number"
                  min={1}
                  value={driftWindow}
                  onChange={(e) => setDriftWindow(e.target.value)}
                />
              </label>
            </div>
            <div className="tl-actions">
              <button
                type="button"
                className="tl-btn tl-btn-secondary"
                onClick={() => void handleDrift(true)}
                disabled={busy}
              >
                Capture Baseline
              </button>
              <button
                type="button"
                className="tl-btn tl-btn-primary"
                onClick={() => void handleDrift(false)}
                disabled={busy}
              >
                Detect Drift
              </button>
            </div>
          </div>
          {driftRes && (
            <div className="tl-result-box">
              {typeof driftRes.regression_probability === "number" && (
                <div className="tl-actions">
                  <StatusBadge
                    tone={
                      driftRes.regression_probability >= 0.5
                        ? "danger"
                        : driftRes.regression_probability > 0
                          ? "warn"
                          : "ok"
                    }
                  >
                    Regression Probability: {(driftRes.regression_probability * 100).toFixed(1)}%
                  </StatusBadge>
                  <span className="tl-muted tl-xs">Runs Compared: {driftRes.runs_compared ?? 0}</span>
                </div>
              )}
              {Array.isArray(driftRes.alerts) && driftRes.alerts.length > 0 && (
                <ul className="tl-feed">
                  {driftRes.alerts.map((al) => (
                    <li key={al.alert_id} className="tl-feed-item">
                      <div className="tl-feed-top">
                        <strong>{al.metric}</strong>
                        <StatusBadge tone={toneForStatus(al.severity)}>{al.severity}</StatusBadge>
                      </div>
                      <div>{al.summary}</div>
                    </li>
                  ))}
                </ul>
              )}
              <JsonBlock title="Drift Output" data={driftRes} />
            </div>
          )}
        </div>
      </div>

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Recorded Runs ({runs.length})</h3>
          {runs.length === 0 ? (
            <p className="tl-muted">Click "Load Runtime History" to list saved runs.</p>
          ) : (
            <table className="tl-table">
              <thead>
                <tr>
                  <th>Run ID</th>
                  <th>Status</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r, i) => {
                  const id = String(r.id || `run-${i}`);
                  const rt = (r.runtime as Record<string, unknown> | undefined) || {};
                  return (
                    <tr key={id}>
                      <td className="tl-mono tl-xs">{id}</td>
                      <td className="tl-mono tl-xs">exit={String(rt.exit_status ?? "?")}</td>
                      <td className="tl-xs">{String(r.timestamp || rt?.timestamp_utc || r.created_at || "")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="tl-card">
          <h3>Compare Runtime Runs</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleCompare(e)}>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Previous Run ID (optional)</span>
                <input value={prevId} onChange={(e) => setPrevId(e.target.value)} placeholder="latest - 1" />
              </label>
              <label className="tl-field">
                <span>Current Run ID (optional)</span>
                <input value={currId} onChange={(e) => setCurrId(e.target.value)} placeholder="latest" />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-secondary" disabled={busy}>
              Compare Runs
            </button>
          </form>
          {compareRes && <JsonBlock title="Run Comparison" data={compareRes} />}
        </div>
      </div>
    </section>
  );
}
