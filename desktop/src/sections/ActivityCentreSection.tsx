import { useCallback, useEffect, useState } from "react";
import { ActivityRecord, apiClient } from "../api/client";
import { ErrorBanner, formatApiError, SectionSharedProps, StatusBadge, toneForStatus } from "./common";

export function ActivityCentreSection({
  activeProject,
  monitorStatus,
  onStartMonitor,
  onStopMonitor,
}: SectionSharedProps) {
  const [activities, setActivities] = useState<ActivityRecord[]>([]);
  const [opFilter, setOpFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadActivities = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.listActivities(
        activeProject?.project_id,
        opFilter.trim() || undefined,
        100,
      );
      setActivities(res.activities || []);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }, [activeProject?.project_id, opFilter]);

  useEffect(() => {
    void loadActivities();
  }, [loadActivities]);

  const handleToggleMonitor = async () => {
    setBusy(true);
    setError(null);
    try {
      if (monitorStatus?.running) {
        await onStopMonitor();
      } else {
        await onStartMonitor();
      }
      await loadActivities();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Activity Centre">
      <div className="tl-section-header">
        <div>
          <h2>Activity Centre</h2>
          <p className="tl-muted">
            Live audit stream across API operations, CLI terminal executions, and AST-only background monitor scans.
          </p>
        </div>
        <div className="tl-actions">
          <StatusBadge tone={monitorStatus?.running ? "ok" : "neutral"}>
            {monitorStatus?.running ? "Monitor Running" : "Monitor Stopped"}
          </StatusBadge>
          <button
            type="button"
            className={monitorStatus?.running ? "tl-btn tl-btn-danger" : "tl-btn tl-btn-primary"}
            onClick={() => void handleToggleMonitor()}
            disabled={busy}
          >
            {monitorStatus?.running ? "Stop Monitor" : "Start Monitor"}
          </button>
          <button
            type="button"
            className="tl-btn tl-btn-secondary"
            onClick={() => void loadActivities()}
            disabled={busy}
          >
            Refresh Feed
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <div className="tl-inline-form">
          <label className="tl-field-inline">
            <span>Operation Filter</span>
            <input
              value={opFilter}
              onChange={(e) => setOpFilter(e.target.value)}
              placeholder="e.g. investigations.run"
            />
          </label>
          <button
            type="button"
            className="tl-btn tl-btn-secondary tl-btn-xs"
            onClick={() => void loadActivities()}
            disabled={busy}
          >
            Apply Filter
          </button>
        </div>

        {activities.length === 0 ? (
          <p className="tl-muted">No recorded activities match the current filter.</p>
        ) : (
          <table className="tl-table">
            <thead>
              <tr>
                <th>Operation</th>
                <th>Status</th>
                <th>Summary</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {activities.map((a) => (
                <tr key={a.activity_id}>
                  <td className="tl-mono tl-xs">{a.op_name}</td>
                  <td>
                    <StatusBadge tone={toneForStatus(a.status)}>{a.status}</StatusBadge>
                  </td>
                  <td>{a.summary}</td>
                  <td className="tl-mono tl-xs">{a.started_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
