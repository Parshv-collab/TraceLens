import { FormEvent, useEffect, useState } from "react";
import { apiClient, PredictiveImpactPayload } from "../api/client";
import {
  buildRepoPayload,
  ErrorBanner,
  formatApiError,
  SectionSharedProps,
  StatusBadge,
  toneForStatus,
} from "./common";

export function ImpactSection({ activeProject }: SectionSharedProps) {
  const [repoPath, setRepoPath] = useState(activeProject?.repo_path || "");
  const [baseRev, setBaseRev] = useState("HEAD~1");
  const [headRev, setHeadRev] = useState("HEAD");
  const [srcDir, setSrcDir] = useState(activeProject?.src_dir || ".");
  const [maxCommits, setMaxCommits] = useState("20");
  const [topN, setTopN] = useState("20");
  const [impact, setImpact] = useState<PredictiveImpactPayload | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setRepoPath(activeProject.repo_path);
      setSrcDir(activeProject.src_dir || ".");
    }
  }, [activeProject]);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.analyzeImpact({
        ...buildRepoPayload(activeProject, repoPath),
        base: baseRev.trim() || "HEAD",
        head: headRev.trim() || "HEAD",
        src: srcDir.trim() || ".",
        max_commits: Number(maxCommits) || 20,
        top: Number(topN) || 20,
      });
      setImpact(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Impact">
      <div className="tl-section-header">
        <div>
          <h2>Predictive Change-Impact Intelligence (C1)</h2>
          <p className="tl-muted">
            6-signal weighted risk scoring across AST diff magnitude, graph blast radius, mutation density, semantic risk, runtime hotspots, and churn.
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <form className="tl-form-grid" onSubmit={(e) => void handleAnalyze(e)}>
          <label className="tl-field">
            <span>Repository Path</span>
            <input value={repoPath} onChange={(e) => setRepoPath(e.target.value)} placeholder="/path/to/repo" />
          </label>
          <label className="tl-field">
            <span>Base Rev</span>
            <input value={baseRev} onChange={(e) => setBaseRev(e.target.value)} />
          </label>
          <label className="tl-field">
            <span>Head Rev</span>
            <input value={headRev} onChange={(e) => setHeadRev(e.target.value)} />
          </label>
          <label className="tl-field">
            <span>Src Dir</span>
            <input value={srcDir} onChange={(e) => setSrcDir(e.target.value)} />
          </label>
          <label className="tl-field">
            <span>Max Commits</span>
            <input type="number" min={1} value={maxCommits} onChange={(e) => setMaxCommits(e.target.value)} />
          </label>
          <label className="tl-field">
            <span>Top Symbols</span>
            <input type="number" min={1} value={topN} onChange={(e) => setTopN(e.target.value)} />
          </label>
          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              {busy ? "Scoring..." : "Analyze Impact"}
            </button>
          </div>
        </form>
      </div>

      {impact && (
        <>
          <div className="tl-card">
            <h3>Symbol Risk Scores ({impact.symbol_scores.length})</h3>
            {impact.symbol_scores.length === 0 ? (
              <p className="tl-muted">No symbol risk scores computed.</p>
            ) : (
              <table className="tl-table">
                <thead>
                  <tr>
                    <th>Symbol</th>
                    <th>Location</th>
                    <th>Score</th>
                    <th>Tier</th>
                    <th>6-Signal Breakdown</th>
                  </tr>
                </thead>
                <tbody>
                  {impact.symbol_scores.map((s, idx) => (
                    <tr key={`${s.file}-${s.symbol}-${idx}`}>
                      <td className="tl-mono">{s.symbol}</td>
                      <td className="tl-mono tl-xs">
                        {s.file}:{s.lineno}
                      </td>
                      <td>
                        <strong>{s.score.toFixed(1)}</strong>
                      </td>
                      <td>
                        <StatusBadge tone={toneForStatus(s.risk_tier)}>{s.risk_tier}</StatusBadge>
                      </td>
                      <td className="tl-xs">
                        {s.factors.map((f) => `${f.name}=${f.score.toFixed(1)}`).join(" · ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="tl-grid-2">
            <div className="tl-card">
              <h3>Recommended Actions</h3>
              {impact.recommended_actions.length ? (
                <ul className="tl-list">
                  {impact.recommended_actions.map((act, idx) => (
                    <li key={idx}>{act}</li>
                  ))}
                </ul>
              ) : (
                <p className="tl-muted">No specific actions recommended.</p>
              )}
            </div>
            <div className="tl-card">
              <h3>Limitations &amp; Caveats</h3>
              {impact.limitations.length ? (
                <ul className="tl-list">
                  {impact.limitations.map((lim, idx) => (
                    <li key={idx} className="tl-muted tl-xs">
                      {lim}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="tl-muted">None noted.</p>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
