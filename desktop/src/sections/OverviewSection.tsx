import { useCallback, useEffect, useState } from "react";
import {
  apiClient,
  getConnection,
  HealthResponse,
  initConnectionFromRuntime,
  OverviewResponse,
} from "../api/client";
import { ErrorBanner, SectionSharedProps, StatusBadge, toneForStatus } from "./common";

export function OverviewSection({
  activeProject,
  monitorStatus,
  onStartMonitor,
  onStopMonitor,
  onNavigate,
}: SectionSharedProps) {
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [intervalInput, setIntervalInput] = useState<string>("30");
  const [loading, setLoading] = useState(false);
  const [monitorBusy, setMonitorBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      if (!getConnection().baseUrl) {
        await initConnectionFromRuntime();
      }
      const [ov, hl] = await Promise.all([apiClient.getOverview(), apiClient.health()]);
      setOverview(ov);
      if (hl && typeof hl.status === "string") {
        setHealth(hl);
      }
      if (ov.monitor?.interval_s) {
        setIntervalInput(String(ov.monitor.interval_s));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const effectiveMonitor = monitorStatus ?? overview?.monitor ?? null;

  const handleToggleMonitor = async () => {
    setMonitorBusy(true);
    setError(null);
    try {
      if (effectiveMonitor?.running) {
        await onStopMonitor();
      } else {
        const parsed = Number(intervalInput);
        await onStartMonitor(Number.isFinite(parsed) && parsed >= 1 ? parsed : 30);
      }
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setMonitorBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Overview">
      <div className="tl-section-header">
        <div>
          <h2>Workstation Overview</h2>
          <p className="tl-muted">
            Local-first behavioural verification, evidence graph intelligence, and audit telemetry.
          </p>
        </div>
        <div className="tl-actions">
          {health && typeof health.status === "string" && (
            <StatusBadge tone="ok">
              API {String(health.status).toUpperCase()} · v{health.version ?? "0.1.0"}
            </StatusBadge>
          )}
          <button
            type="button"
            className="tl-btn tl-btn-secondary"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? "Refreshing..." : "Refresh Overview"}
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-kpi-grid">
        <div className="tl-kpi-card">
          <div className="tl-kpi-label">Registered Projects</div>
          <div className="tl-kpi-value">{overview?.counts.projects_count ?? 0}</div>
          <div className="tl-kpi-sub">
            Active: {activeProject ? activeProject.name : "None selected"}
          </div>
        </div>
        <div className="tl-kpi-card">
          <div className="tl-kpi-label">Investigations</div>
          <div className="tl-kpi-value">{overview?.counts.investigations_count ?? 0}</div>
          <div className="tl-kpi-sub">SHA-256 verified reports</div>
        </div>
        <div className="tl-kpi-card">
          <div className="tl-kpi-label">Recorded Activities</div>
          <div className="tl-kpi-value">{overview?.counts.activities_count ?? 0}</div>
          <div className="tl-kpi-sub">Audit log events</div>
        </div>
        <div className="tl-kpi-card">
          <div className="tl-kpi-label">Generated Reports</div>
          <div className="tl-kpi-value">{overview?.counts.reports_count ?? 0}</div>
          <div className="tl-kpi-sub">HTML · PDF · SARIF · JSON</div>
        </div>
        <div className="tl-kpi-card">
          <div className="tl-kpi-label">Drift Snapshots</div>
          <div className="tl-kpi-value">{overview?.counts.drift_snapshots_count ?? 0}</div>
          <div className="tl-kpi-sub">Baseline comparisons</div>
        </div>
      </div>

      <div className="tl-card">
        <div className="tl-card-header">
          <div>
            <h3>AST-Only Background Monitor</h3>
            <p className="tl-muted">
              Stopped by default. Watches registered repositories in read-only AST mode (allow_execution=false).
            </p>
          </div>
          <StatusBadge tone={effectiveMonitor?.running ? "ok" : "neutral"}>
            {effectiveMonitor?.running ? "Monitor Running" : "Monitor Stopped"}
          </StatusBadge>
        </div>
        <div className="tl-inline-form">
          <label className="tl-field-inline">
            <span>Poll Interval (s)</span>
            <input
              type="number"
              min={1}
              step={1}
              value={intervalInput}
              onChange={(e) => setIntervalInput(e.target.value)}
              aria-label="Overview Monitor Interval"
            />
          </label>
          <button
            type="button"
            className={effectiveMonitor?.running ? "tl-btn tl-btn-danger" : "tl-btn tl-btn-primary"}
            onClick={() => void handleToggleMonitor()}
            disabled={monitorBusy}
          >
            {effectiveMonitor?.running ? "Stop Monitor" : "Start Monitor"}
          </button>
          <span className="tl-muted">
            Polls: {effectiveMonitor?.poll_count ?? 0} · Watched: {effectiveMonitor?.watched_projects ?? 0}
            {effectiveMonitor?.last_poll_at ? ` · Last poll: ${effectiveMonitor.last_poll_at}` : ""}
          </span>
        </div>
      </div>

      <div className="tl-grid-2">
        <div className="tl-card">
          <div className="tl-card-header">
            <h3>Recent Investigations</h3>
            <button
              type="button"
              className="tl-btn tl-btn-ghost tl-btn-xs"
              onClick={() => onNavigate("investigations")}
            >
              Open Investigations
            </button>
          </div>
          {overview?.recent_investigations?.length ? (
            <table className="tl-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Range</th>
                  <th>Findings</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {overview.recent_investigations.map((inv) => (
                  <tr key={inv.investigation_id}>
                    <td className="tl-mono">{inv.investigation_id}</td>
                    <td className="tl-mono">
                      {inv.base_rev || "HEAD"}..{inv.head_rev || "HEAD"}
                    </td>
                    <td>{inv.findings_count}</td>
                    <td>
                      <StatusBadge tone={toneForStatus(inv.status)}>{inv.status}</StatusBadge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="tl-muted">No stored investigations yet.</p>
          )}
        </div>

        <div className="tl-card">
          <div className="tl-card-header">
            <h3>Recent Activity Feed</h3>
            <button
              type="button"
              className="tl-btn tl-btn-ghost tl-btn-xs"
              onClick={() => onNavigate("activities")}
            >
              Open Activity Centre
            </button>
          </div>
          {overview?.recent_activities?.length ? (
            <ul className="tl-feed">
              {overview.recent_activities.map((act) => (
                <li key={act.activity_id} className="tl-feed-item">
                  <div className="tl-feed-top">
                    <span className="tl-mono">{act.op_name}</span>
                    <StatusBadge tone={toneForStatus(act.status)}>{act.status}</StatusBadge>
                  </div>
                  <div>{act.summary}</div>
                  <div className="tl-muted tl-xs">{act.started_at}</div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="tl-muted">No recent activities logged.</p>
          )}
        </div>
      </div>
    </section>
  );
}
