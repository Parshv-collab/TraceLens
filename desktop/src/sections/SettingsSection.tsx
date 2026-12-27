import { FormEvent, useCallback, useEffect, useState } from "react";
import { apiClient, getConnection, setConnection } from "../api/client";
import { ErrorBanner, formatApiError, SectionSharedProps, StatusBadge } from "./common";

export function SettingsSection({
  monitorStatus,
  onStartMonitor,
  onStopMonitor,
  onRefreshHealth,
  theme,
  onToggleTheme,
}: SectionSharedProps) {
  const [settings, setSettings] = useState<Record<string, unknown>>({});
  const [monitorInterval, setMonitorInterval] = useState("30");
  const [maxCommits, setMaxCommits] = useState("20");
  const [defaultBaseRev, setDefaultBaseRev] = useState("HEAD~1");
  const [readOnlyDefault, setReadOnlyDefault] = useState(true);

  const initialConn = getConnection();
  const [baseUrl, setBaseUrl] = useState(initialConn.baseUrl);
  const [token, setToken] = useState(initialConn.token);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSettings = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.getSettings();
      const s = res.settings || {};
      setSettings(s);
      if (s.monitor_interval_s !== undefined) setMonitorInterval(String(s.monitor_interval_s));
      if (s.max_commits !== undefined) setMaxCommits(String(s.max_commits));
      if (typeof s.default_base_rev === "string") setDefaultBaseRev(s.default_base_rev);
      if (typeof s.read_only_default === "boolean") setReadOnlyDefault(s.read_only_default);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const payload = {
        ...settings,
        theme,
        monitor_interval_s: Math.max(1, Number(monitorInterval) || 30),
        max_commits: Math.max(1, Number(maxCommits) || 20),
        default_base_rev: defaultBaseRev.trim() || "HEAD~1",
        read_only_default: readOnlyDefault,
      };
      const res = await apiClient.updateSettings(payload);
      setSettings(res.settings || payload);
      setNotice("Settings saved to SQLite store.");
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveConnection = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setConnection({ baseUrl, token, source: "manual" });
    try {
      await onRefreshHealth();
      setNotice("Connection updated and health check succeeded.");
    } catch (err) {
      setError(formatApiError(err));
    }
  };

  const handleToggleMonitor = async () => {
    setBusy(true);
    setError(null);
    try {
      if (monitorStatus?.running) {
        await onStopMonitor();
      } else {
        await onStartMonitor(Math.max(1, Number(monitorInterval) || 30));
      }
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Settings">
      <div className="tl-section-header">
        <div>
          <h2>Workstation Settings &amp; Connection</h2>
          <p className="tl-muted">
            Configure default analysis parameters, AST-only background monitor interval, theme, and loopback API auth.
          </p>
        </div>
        <button type="button" className="tl-btn tl-btn-secondary" onClick={onToggleTheme}>
          Theme: {theme === "dark" ? "Dark" : "Light"}
        </button>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {notice && <div className="tl-alert tl-alert-ok">{notice}</div>}

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Analysis &amp; Monitor Defaults</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleSaveSettings(e)}>
            <label className="tl-field">
              <span>Monitor Interval (seconds, &gt;= 1)</span>
              <input
                type="number"
                min={1}
                step={1}
                value={monitorInterval}
                onChange={(e) => setMonitorInterval(e.target.value)}
              />
            </label>
            <label className="tl-field">
              <span>Default Max Commits</span>
              <input
                type="number"
                min={1}
                value={maxCommits}
                onChange={(e) => setMaxCommits(e.target.value)}
              />
            </label>
            <label className="tl-field">
              <span>Default Base Revision</span>
              <input value={defaultBaseRev} onChange={(e) => setDefaultBaseRev(e.target.value)} />
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={readOnlyDefault}
                onChange={(e) => setReadOnlyDefault(e.target.checked)}
              />
              <span>Default investigations to --read-only</span>
            </label>
            <div className="tl-actions">
              <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
                Save Settings
              </button>
              <button
                type="button"
                className={monitorStatus?.running ? "tl-btn tl-btn-danger" : "tl-btn tl-btn-secondary"}
                onClick={() => void handleToggleMonitor()}
                disabled={busy}
              >
                {monitorStatus?.running ? "Stop Monitor" : "Start Monitor"}
              </button>
              <StatusBadge tone={monitorStatus?.running ? "ok" : "neutral"}>
                {monitorStatus?.running ? "Running" : "Stopped"}
              </StatusBadge>
            </div>
          </form>
        </div>

        <div className="tl-card">
          <h3>Loopback API Connection</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleSaveConnection(e)}>
            <label className="tl-field">
              <span>Backend Base URL (blank = Vite /api proxy)</span>
              <input
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="http://127.0.0.1:8765"
              />
            </label>
            <label className="tl-field">
              <span>Bearer Token</span>
              <input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste TRACELENS_API_TOKEN"
              />
            </label>
            <button type="submit" className="tl-btn tl-btn-secondary">
              Apply &amp; Test Connection
            </button>
          </form>
        </div>
      </div>
    </section>
  );
}
