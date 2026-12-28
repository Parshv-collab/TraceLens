import { FormEvent, useCallback, useEffect, useState } from "react";
import { apiClient, InvestigationSummary, ReportRecord } from "../api/client";
import { ErrorBanner, formatApiError, SectionSharedProps, StatusBadge } from "./common";

export function ReportsSection({ activeProject }: SectionSharedProps) {
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [investigationId, setInvestigationId] = useState("");
  const [format, setFormat] = useState<"html" | "pdf" | "sarif" | "json">("html");
  const [outPath, setOutPath] = useState("/tmp/tracelens_report.html");
  const [lastGenerated, setLastGenerated] = useState<ReportRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadReports = useCallback(async () => {
    setError(null);
    try {
      const [rptRes, invRes] = await Promise.all([
        apiClient.listReports(activeProject?.project_id),
        apiClient.listInvestigations(activeProject?.project_id),
      ]);
      setReports(rptRes.reports || []);
      const invList = invRes.investigations || [];
      setInvestigations(invList);
      setInvestigationId((prev) => prev || (invList[0]?.investigation_id ?? ""));
    } catch (err) {
      setError(formatApiError(err));
    }
  }, [activeProject?.project_id]);

  useEffect(() => {
    void loadReports();
  }, [loadReports]);

  const handleFormatChange = (nextFmt: "html" | "pdf" | "sarif" | "json") => {
    setFormat(nextFmt);
    setOutPath((prev) => {
      if (!prev.trim()) return `/tmp/tracelens_report.${nextFmt}`;
      return prev.replace(/\.(html|pdf|sarif|json)$/i, `.${nextFmt}`);
    });
  };

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.generateReport({
        investigation_id: investigationId.trim(),
        format,
        out_path: outPath.trim(),
        project_id: activeProject?.project_id,
      });
      setLastGenerated(res);
      await loadReports();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Reports">
      <div className="tl-section-header">
        <div>
          <h2>Reports &amp; Exports</h2>
          <p className="tl-muted">
            Generate SHA-256 verified HTML, PDF, SARIF 2.1.0, and JSON reports from stored investigations.
          </p>
        </div>
        <button
          type="button"
          className="tl-btn tl-btn-secondary"
          onClick={() => void loadReports()}
          disabled={busy}
        >
          Refresh Reports
        </button>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {lastGenerated && (
        <div className="tl-alert tl-alert-ok">
          Generated {String(lastGenerated.format || "").toUpperCase()} report at{" "}
          <span className="tl-mono">{lastGenerated.file_path}</span> (SHA-256:{" "}
          <span className="tl-mono">{lastGenerated.sha256.slice(0, 12)}...</span>)
        </div>
      )}

      <div className="tl-card">
        <h3>Generate Report</h3>
        <form className="tl-form-grid" onSubmit={(e) => void handleGenerate(e)}>
          <label className="tl-field">
            <span>Investigation ID</span>
            <input
              list="tl-inv-ids"
              value={investigationId}
              onChange={(e) => setInvestigationId(e.target.value)}
              placeholder="INV-..."
              required
            />
            <datalist id="tl-inv-ids">
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id} />
              ))}
            </datalist>
          </label>
          <label className="tl-field">
            <span>Format</span>
            <select
              value={format}
              onChange={(e) => handleFormatChange(e.target.value as "html" | "pdf" | "sarif" | "json")}
            >
              <option value="html">html</option>
              <option value="pdf">pdf</option>
              <option value="sarif">sarif</option>
              <option value="json">json</option>
            </select>
          </label>
          <label className="tl-field">
            <span>Output Path</span>
            <input
              value={outPath}
              onChange={(e) => setOutPath(e.target.value)}
              placeholder="/tmp/tracelens_report.html"
              required
            />
          </label>
          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              {busy ? "Generating..." : "Generate Report"}
            </button>
          </div>
        </form>
      </div>

      <div className="tl-card">
        <h3>Generated Reports ({reports.length})</h3>
        {reports.length === 0 ? (
          <p className="tl-muted">No reports generated yet.</p>
        ) : (
          <table className="tl-table">
            <thead>
              <tr>
                <th>Report ID</th>
                <th>Format</th>
                <th>Investigation</th>
                <th>Output File</th>
                <th>SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.report_id}>
                  <td className="tl-mono tl-xs">{r.report_id}</td>
                  <td>
                    <StatusBadge tone="info">{String(r.format || "").toUpperCase()}</StatusBadge>
                  </td>
                  <td className="tl-mono tl-xs">{r.investigation_id || "-"}</td>
                  <td className="tl-mono tl-xs">{r.file_path}</td>
                  <td className="tl-mono tl-xs">{r.sha256.slice(0, 16)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
