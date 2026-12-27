import { FormEvent, useEffect, useState } from "react";
import { apiClient } from "../api/client";
import {
  buildRepoPayload,
  ErrorBanner,
  formatApiError,
  JsonBlock,
  SectionSharedProps,
  StatusBadge,
} from "./common";

export function HistorySection({ activeProject }: SectionSharedProps) {
  const [repoPath, setRepoPath] = useState(activeProject?.repo_path || "");
  const [diffBase, setDiffBase] = useState("HEAD~1");
  const [diffHead, setDiffHead] = useState("HEAD");
  const [diffSrc, setDiffSrc] = useState(activeProject?.src_dir || ".");
  const [diffRes, setDiffRes] = useState<Record<string, unknown> | null>(null);

  const [goodRev, setGoodRev] = useState("HEAD~5");
  const [badRev, setBadRev] = useState("HEAD");
  const [bisectFile, setBisectFile] = useState("");
  const [bisectFunc, setBisectFunc] = useState("");
  const [bisectRes, setBisectRes] = useState<Record<string, unknown> | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setRepoPath(activeProject.repo_path);
      setDiffSrc(activeProject.src_dir || ".");
    }
  }, [activeProject]);

  const handleHistoryDiff = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.historyDiff({
        ...buildRepoPayload(activeProject, repoPath),
        base: diffBase.trim() || "HEAD~1",
        head: diffHead.trim() || "HEAD",
        src: diffSrc.trim() || ".",
      });
      setDiffRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleBisect = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.historyBisect({
        ...buildRepoPayload(activeProject, repoPath),
        good_rev: goodRev.trim(),
        bad_rev: badRev.trim(),
        file: bisectFile.trim(),
        func: bisectFunc.trim(),
      });
      setBisectRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="History">
      <div className="tl-section-header">
        <div>
          <h2>Historical Intelligence &amp; Semantic Bisect</h2>
          <p className="tl-muted">
            Inspect commit-to-commit semantic expression diffs and pinpoint the first behaviour-breaking commit.
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Semantic Commit Diff</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleHistoryDiff(e)}>
            <label className="tl-field">
              <span>Repository Path</span>
              <input value={repoPath} onChange={(e) => setRepoPath(e.target.value)} placeholder="/path/to/repo" />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Diff Base Rev</span>
                <input value={diffBase} onChange={(e) => setDiffBase(e.target.value)} required />
              </label>
              <label className="tl-field">
                <span>Diff Head Rev</span>
                <input value={diffHead} onChange={(e) => setDiffHead(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>Src Dir</span>
                <input value={diffSrc} onChange={(e) => setDiffSrc(e.target.value)} />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              Run History Diff
            </button>
          </form>
          {diffRes && (
            <div className="tl-result-box">
              {typeof diffRes.commit_classification === "string" && (
                <StatusBadge tone="info">{diffRes.commit_classification}</StatusBadge>
              )}
              <JsonBlock title="Commit Diff Analysis" data={diffRes} />
            </div>
          )}
        </div>

        <div className="tl-card">
          <h3>Semantic Bisect</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleBisect(e)}>
            <label className="tl-field">
              <span>Bisect Repository Path</span>
              <input value={repoPath} onChange={(e) => setRepoPath(e.target.value)} placeholder="/path/to/repo" />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Good Rev</span>
                <input value={goodRev} onChange={(e) => setGoodRev(e.target.value)} required />
              </label>
              <label className="tl-field">
                <span>Bad Rev</span>
                <input value={badRev} onChange={(e) => setBadRev(e.target.value)} required />
              </label>
            </div>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Target File</span>
                <input
                  value={bisectFile}
                  onChange={(e) => setBisectFile(e.target.value)}
                  placeholder="pricing.py"
                  required
                />
              </label>
              <label className="tl-field">
                <span>Function Name</span>
                <input
                  value={bisectFunc}
                  onChange={(e) => setBisectFunc(e.target.value)}
                  placeholder="tier_fee"
                  required
                />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              Run Semantic Bisect
            </button>
          </form>
          {bisectRes && (
            <div className="tl-result-box">
              {Boolean(bisectRes.first_bad_commit) && (
                <StatusBadge tone="danger">
                  First Bad Commit: {String(bisectRes.first_bad_commit)}
                </StatusBadge>
              )}
              <JsonBlock title="Bisect Trace" data={bisectRes} />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
