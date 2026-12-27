import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  apiClient,
  CapsuleExportResponse,
  CapsuleReplayResponse,
  InvestigationSummary,
} from "../api/client";
import {
  buildRepoPayload,
  ErrorBanner,
  formatApiError,
  JsonBlock,
  SectionSharedProps,
  StatusBadge,
  toneForStatus,
} from "./common";

export function InvestigationsSection({ activeProject }: SectionSharedProps) {
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingList, setLoadingList] = useState(false);

  // Run Investigation form
  const [repo, setRepo] = useState(activeProject?.repo_path || "");
  const [base, setBase] = useState("HEAD~1");
  const [head, setHead] = useState("HEAD");
  const [src, setSrc] = useState(activeProject?.src_dir || ".");
  const [tests, setTests] = useState(activeProject?.tests_dir || "tests");
  const [entry, setEntry] = useState("");
  const [intent, setIntent] = useState("");
  const [exportCapPath, setExportCapPath] = useState("");
  const [maxCommits, setMaxCommits] = useState("20");
  const [readOnly, setReadOnly] = useState(true);
  const [checkDrift, setCheckDrift] = useState(false);
  const [includeFlakiness, setIncludeFlakiness] = useState(false);
  const [runFlakiness, setRunFlakiness] = useState(false);
  const [includeDependencies, setIncludeDependencies] = useState(false);
  const [runRuntime, setRunRuntime] = useState(false);
  const [runMutation, setRunMutation] = useState(false);
  const [synthTests, setSynthTests] = useState(false);
  const [bisect, setBisect] = useState(false);
  const [runBusy, setRunBusy] = useState(false);

  // Capsule export & replay
  const [capInvId, setCapInvId] = useState("");
  const [capOutPath, setCapOutPath] = useState("");
  const [capExportRes, setCapExportRes] = useState<CapsuleExportResponse | null>(null);
  const [capReplayPath, setCapReplayPath] = useState("");
  const [capReplayRepo, setCapReplayRepo] = useState(activeProject?.repo_path || "");
  const [authorizeExec, setAuthorizeExec] = useState(false);
  const [capReplayRes, setCapReplayRes] = useState<CapsuleReplayResponse | null>(null);
  const [capBusy, setCapBusy] = useState(false);

  useEffect(() => {
    if (activeProject) {
      setRepo(activeProject.repo_path);
      setSrc(activeProject.src_dir || ".");
      setTests(activeProject.tests_dir || "tests");
      setCapReplayRepo(activeProject.repo_path);
    }
  }, [activeProject]);

  const loadInvestigations = useCallback(async () => {
    setLoadingList(true);
    setError(null);
    try {
      const res = await apiClient.listInvestigations(activeProject?.project_id);
      setInvestigations(res.investigations || []);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setLoadingList(false);
    }
  }, [activeProject?.project_id]);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  const handleRunInvestigation = async (e: FormEvent) => {
    e.preventDefault();
    setRunBusy(true);
    setError(null);
    try {
      const res = await apiClient.runInvestigation({
        ...buildRepoPayload(activeProject, repo),
        base: base.trim() || "HEAD",
        head: head.trim() || "HEAD",
        src: src.trim() || ".",
        tests: tests.trim() || "tests",
        entry: entry.trim() || undefined,
        intent: intent.trim() || undefined,
        read_only: readOnly,
        check_drift: checkDrift,
        include_flakiness: includeFlakiness,
        run_flakiness: runFlakiness,
        include_dependencies: includeDependencies,
        run_runtime: runRuntime,
        run_mutation: runMutation,
        synth_tests: synthTests,
        bisect,
        max_commits: Number(maxCommits) || 20,
        export_capsule_path: exportCapPath.trim() || undefined,
      });
      setSelectedDetail(res);
      if (typeof res.investigation_id === "string") {
        setCapInvId(res.investigation_id);
      }
      await loadInvestigations();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setRunBusy(false);
    }
  };

  const handleInspect = async (invId: string) => {
    setError(null);
    try {
      const detail = await apiClient.getInvestigation(invId);
      setSelectedDetail(detail.result || detail);
      setCapInvId(invId);
    } catch (err) {
      setError(formatApiError(err));
    }
  };

  const handleExportCapsule = async (e: FormEvent) => {
    e.preventDefault();
    setCapBusy(true);
    setError(null);
    try {
      const res = await apiClient.exportCapsule({
        investigation_id: capInvId.trim() || undefined,
        out_path: capOutPath.trim(),
        base_rev: base.trim() || undefined,
        head_rev: head.trim() || undefined,
      });
      setCapExportRes(res);
      setCapReplayPath(capOutPath.trim());
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setCapBusy(false);
    }
  };

  const handleReplayCapsule = async (e: FormEvent) => {
    e.preventDefault();
    setCapBusy(true);
    setError(null);
    try {
      const res = await apiClient.replayCapsule({
        capsule_path: capReplayPath.trim(),
        authorize_exec: authorizeExec,
        repo_root: capReplayRepo.trim() || undefined,
      });
      setCapReplayRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setCapBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Investigations">
      <div className="tl-section-header">
        <div>
          <h2>Investigations &amp; Capsules</h2>
          <p className="tl-muted">
            Run multi-department correlated investigations, inspect evidence graphs, and export/replay tamper-evident capsules.
          </p>
        </div>
        <button
          type="button"
          className="tl-btn tl-btn-secondary"
          onClick={() => void loadInvestigations()}
          disabled={loadingList}
        >
          Refresh List
        </button>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <h3>Run Investigation</h3>
        <form className="tl-form-stack" onSubmit={(e) => void handleRunInvestigation(e)}>
          <div className="tl-form-grid">
            <label className="tl-field">
              <span>Repository Path</span>
              <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="/path/to/repo" />
            </label>
            <label className="tl-field">
              <span>Base Revision</span>
              <input value={base} onChange={(e) => setBase(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Head Revision</span>
              <input value={head} onChange={(e) => setHead(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Src Dir</span>
              <input value={src} onChange={(e) => setSrc(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Tests Dir</span>
              <input value={tests} onChange={(e) => setTests(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Entrypoint (optional)</span>
              <input value={entry} onChange={(e) => setEntry(e.target.value)} placeholder="app.py" />
            </label>
            <label className="tl-field">
              <span>Intent Contract (--intent)</span>
              <input value={intent} onChange={(e) => setIntent(e.target.value)} placeholder="intent.json" />
            </label>
            <label className="tl-field">
              <span>Export Capsule Path (optional)</span>
              <input
                value={exportCapPath}
                onChange={(e) => setExportCapPath(e.target.value)}
                placeholder="/tmp/out.tlcapsule.json"
              />
            </label>
            <label className="tl-field">
              <span>Max Commits</span>
              <input type="number" value={maxCommits} onChange={(e) => setMaxCommits(e.target.value)} />
            </label>
          </div>

          <div className="tl-checkbox-row">
            <label className="tl-check">
              <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
              <span>Read-only (--read-only)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={checkDrift} onChange={(e) => setCheckDrift(e.target.checked)} />
              <span>Check Drift (--check-drift)</span>
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={includeFlakiness}
                onChange={(e) => setIncludeFlakiness(e.target.checked)}
              />
              <span>Static Flakiness (--include-flakiness)</span>
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={runFlakiness}
                onChange={(e) => setRunFlakiness(e.target.checked)}
              />
              <span>Run Flakiness (--run-flakiness)</span>
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={includeDependencies}
                onChange={(e) => setIncludeDependencies(e.target.checked)}
              />
              <span>Dependencies (--include-dependencies)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={runRuntime} onChange={(e) => setRunRuntime(e.target.checked)} />
              <span>Run Runtime (--run-runtime)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={runMutation} onChange={(e) => setRunMutation(e.target.checked)} />
              <span>Run Mutation (--run-mutation)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={synthTests} onChange={(e) => setSynthTests(e.target.checked)} />
              <span>Synth Tests (--synth-tests)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={bisect} onChange={(e) => setBisect(e.target.checked)} />
              <span>Semantic Bisect (--bisect)</span>
            </label>
          </div>

          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={runBusy}>
              {runBusy ? "Running Investigation..." : "Run Investigation"}
            </button>
          </div>
        </form>
      </div>

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Stored Investigations ({investigations.length})</h3>
          {investigations.length === 0 ? (
            <p className="tl-muted">No stored investigations.</p>
          ) : (
            <table className="tl-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Revisions</th>
                  <th>Findings</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {investigations.map((inv) => (
                  <tr key={inv.investigation_id}>
                    <td className="tl-mono tl-xs">{inv.investigation_id}</td>
                    <td className="tl-mono tl-xs">
                      {inv.base_rev || "HEAD"}..{inv.head_rev || "HEAD"}
                    </td>
                    <td>{inv.findings_count}</td>
                    <td>
                      <StatusBadge tone={toneForStatus(inv.status)}>{inv.status}</StatusBadge>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="tl-btn tl-btn-secondary tl-btn-xs"
                        onClick={() => void handleInspect(inv.investigation_id)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="tl-card">
          <h3>Investigation Capsules (Export &amp; Replay)</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleExportCapsule(e)}>
            <label className="tl-field">
              <span>Investigation ID</span>
              <input
                value={capInvId}
                onChange={(e) => setCapInvId(e.target.value)}
                placeholder="INV-..."
                required
              />
            </label>
            <label className="tl-field">
              <span>Capsule Output Path</span>
              <input
                value={capOutPath}
                onChange={(e) => setCapOutPath(e.target.value)}
                placeholder="/tmp/investigation.tlcapsule.json"
                required
              />
            </label>
            <button type="submit" className="tl-btn tl-btn-secondary" disabled={capBusy}>
              Export Capsule
            </button>
          </form>
          {capExportRes && <JsonBlock title="Capsule Exported" data={capExportRes} />}

          <hr className="tl-divider" />

          <form className="tl-form-stack" onSubmit={(e) => void handleReplayCapsule(e)}>
            <label className="tl-field">
              <span>Capsule File Path</span>
              <input
                value={capReplayPath}
                onChange={(e) => setCapReplayPath(e.target.value)}
                placeholder="/tmp/investigation.tlcapsule.json"
                required
              />
            </label>
            <label className="tl-field">
              <span>Target Repo Override (optional)</span>
              <input value={capReplayRepo} onChange={(e) => setCapReplayRepo(e.target.value)} />
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={authorizeExec}
                onChange={(e) => setAuthorizeExec(e.target.checked)}
              />
              <span>Authorize test execution (authorize_exec)</span>
            </label>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={capBusy}>
              Replay Capsule
            </button>
          </form>
          {capReplayRes && <JsonBlock title="Capsule Replay Result" data={capReplayRes} />}
        </div>
      </div>

      {selectedDetail && (
        <div className="tl-card">
          <h3>Investigation Detail</h3>
          <JsonBlock data={selectedDetail} />
        </div>
      )}
    </section>
  );
}
