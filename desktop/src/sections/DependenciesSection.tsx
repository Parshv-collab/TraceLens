import { FormEvent, useEffect, useState } from "react";
import { apiClient, DependencyReportPayload } from "../api/client";
import {
  buildProjectPayload,
  ErrorBanner,
  formatApiError,
  SectionSharedProps,
  StatusBadge,
  toneForStatus,
} from "./common";

export function DependenciesSection({ activeProject }: SectionSharedProps) {
  const [projectPath, setProjectPath] = useState(activeProject?.repo_path || "");
  const [baseRev, setBaseRev] = useState("");
  const [headRev, setHeadRev] = useState("");
  const [srcDir, setSrcDir] = useState(activeProject?.src_dir || ".");
  const [report, setReport] = useState<DependencyReportPayload | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setProjectPath(activeProject.repo_path);
      setSrcDir(activeProject.src_dir || ".");
    }
  }, [activeProject]);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.analyzeDependencies({
        ...buildProjectPayload(activeProject, projectPath),
        base: baseRev.trim() || undefined,
        head: headRev.trim() || undefined,
        src: srcDir.trim() || ".",
      });
      setReport(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Dependencies">
      <div className="tl-section-header">
        <div>
          <h2>Dependency Behaviour Intelligence (C4)</h2>
          <p className="tl-muted">
            Offline-safe manifest parsing, spec diffing across revisions, impacted callers, and deprecated API detection.
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <form className="tl-form-grid" onSubmit={(e) => void handleAnalyze(e)}>
          <label className="tl-field">
            <span>Project Path</span>
            <input value={projectPath} onChange={(e) => setProjectPath(e.target.value)} placeholder="/path/to/project" />
          </label>
          <label className="tl-field">
            <span>Base Rev (optional)</span>
            <input value={baseRev} onChange={(e) => setBaseRev(e.target.value)} placeholder="HEAD~1" />
          </label>
          <label className="tl-field">
            <span>Head Rev (optional)</span>
            <input value={headRev} onChange={(e) => setHeadRev(e.target.value)} placeholder="HEAD" />
          </label>
          <label className="tl-field">
            <span>Src Dir</span>
            <input value={srcDir} onChange={(e) => setSrcDir(e.target.value)} />
          </label>
          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              {busy ? "Analyzing..." : "Analyze Dependencies"}
            </button>
          </div>
        </form>
      </div>

      {report && (
        <>
          <div className="tl-grid-2">
            <div className="tl-card">
              <h3>Manifest Specifications ({report.dependencies.length})</h3>
              {report.dependencies.length === 0 ? (
                <p className="tl-muted">No dependencies declared.</p>
              ) : (
                <table className="tl-table">
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Spec</th>
                      <th>Installed</th>
                      <th>Source</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.dependencies.map((d, idx) => (
                      <tr key={`${d.name}-${d.source}-${idx}`}>
                        <td className="tl-mono">{d.name}</td>
                        <td className="tl-mono tl-xs">{d.spec || "*"}</td>
                        <td className="tl-mono tl-xs">{d.installed_version || "n/a"}</td>
                        <td className="tl-xs">{d.source}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="tl-card">
              <h3>Risk Findings ({report.findings.length})</h3>
              {report.findings.length === 0 ? (
                <p className="tl-muted">No dependency risk findings detected.</p>
              ) : (
                <table className="tl-table">
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Kind</th>
                      <th>Severity</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.findings.map((f, idx) => (
                      <tr key={`${f.package}-${f.risk_kind}-${idx}`}>
                        <td className="tl-mono">{f.package}</td>
                        <td className="tl-mono tl-xs">{f.risk_kind}</td>
                        <td>
                          <StatusBadge tone={toneForStatus(f.severity)}>{f.severity}</StatusBadge>
                        </td>
                        <td>{f.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          <div className="tl-card">
            <h3>Unused / Missing &amp; Limitations</h3>
            <p className="tl-xs">
              <strong>Unused / Missing:</strong>{" "}
              {report.unused_or_missing.length ? report.unused_or_missing.join(", ") : "None"}
            </p>
            {report.limitations.length > 0 && (
              <ul className="tl-list">
                {report.limitations.map((lim, idx) => (
                  <li key={idx} className="tl-muted tl-xs">
                    {lim}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
