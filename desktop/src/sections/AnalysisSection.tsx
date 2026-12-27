import { FormEvent, useEffect, useState } from "react";
import {
  apiClient,
  PRAnalysisPayload,
  RefactorVerifyItem,
  SemanticVerdictPayload,
} from "../api/client";
import {
  buildProjectPayload,
  buildRepoPayload,
  ErrorBanner,
  formatApiError,
  JsonBlock,
  SectionSharedProps,
  StatusBadge,
  toneForStatus,
} from "./common";

export function AnalysisSection({ activeProject }: SectionSharedProps) {
  const [error, setError] = useState<string | null>(null);

  // Check-expr state
  const [exprOld, setExprOld] = useState("x >= 10");
  const [exprNew, setExprNew] = useState("x > 10");
  const [varTypes, setVarTypes] = useState("x=int");
  const [boundLo, setBoundLo] = useState("");
  const [boundHi, setBoundHi] = useState("");
  const [exprResult, setExprResult] = useState<SemanticVerdictPayload | null>(null);
  const [exprBusy, setExprBusy] = useState(false);

  // Verify-refactor state
  const [refRepo, setRefRepo] = useState(activeProject?.repo_path || "");
  const [refBase, setRefBase] = useState("HEAD~1");
  const [refHead, setRefHead] = useState("HEAD");
  const [refSrc, setRefSrc] = useState(activeProject?.src_dir || ".");
  const [refItems, setRefItems] = useState<RefactorVerifyItem[] | null>(null);
  const [refBusy, setRefBusy] = useState(false);

  // Mine-domains state
  const [mineProject, setMineProject] = useState(activeProject?.repo_path || "");
  const [mineMargin, setMineMargin] = useState("2");
  const [mineResult, setMineResult] = useState<Record<string, unknown> | null>(null);
  const [mineBusy, setMineBusy] = useState(false);

  // PR analysis state
  const [prRepo, setPrRepo] = useState(activeProject?.repo_path || "");
  const [prBase, setPrBase] = useState("HEAD~1");
  const [prHead, setPrHead] = useState("HEAD");
  const [prSrc, setPrSrc] = useState(activeProject?.src_dir || ".");
  const [prTests, setPrTests] = useState(activeProject?.tests_dir || "tests");
  const [prIntent, setPrIntent] = useState("");
  const [prRuntime, setPrRuntime] = useState(false);
  const [prMutation, setPrMutation] = useState(false);
  const [prResult, setPrResult] = useState<PRAnalysisPayload | null>(null);
  const [prBusy, setPrBusy] = useState(false);

  useEffect(() => {
    if (activeProject) {
      setRefRepo(activeProject.repo_path);
      setRefSrc(activeProject.src_dir || ".");
      setMineProject(activeProject.repo_path);
      setPrRepo(activeProject.repo_path);
      setPrSrc(activeProject.src_dir || ".");
      setPrTests(activeProject.tests_dir || "tests");
    }
  }, [activeProject]);

  const handleCheckExpr = async (e: FormEvent) => {
    e.preventDefault();
    setExprBusy(true);
    setError(null);
    try {
      const types = varTypes
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const bounds: [number, number] | null =
        boundLo.trim() !== "" && boundHi.trim() !== ""
          ? [Number(boundLo), Number(boundHi)]
          : null;
      const res = await apiClient.checkExpr({
        expr_old: exprOld,
        expr_new: exprNew,
        types,
        bounds,
      });
      setExprResult(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setExprBusy(false);
    }
  };

  const handleVerifyRefactor = async (e: FormEvent) => {
    e.preventDefault();
    setRefBusy(true);
    setError(null);
    try {
      const res = await apiClient.verifyRefactor({
        ...buildRepoPayload(activeProject, refRepo),
        base: refBase.trim() || "HEAD~1",
        head: refHead.trim() || "HEAD",
        src: refSrc.trim() || ".",
      });
      setRefItems(res.items || res.results || []);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setRefBusy(false);
    }
  };

  const handleMineDomains = async (e: FormEvent) => {
    e.preventDefault();
    setMineBusy(true);
    setError(null);
    try {
      const res = await apiClient.mineDomains({
        ...buildProjectPayload(activeProject, mineProject),
        margin: Number(mineMargin) || 2,
      });
      setMineResult(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setMineBusy(false);
    }
  };

  const handleAnalyzePr = async (e: FormEvent) => {
    e.preventDefault();
    setPrBusy(true);
    setError(null);
    try {
      const res = await apiClient.analyzePr({
        ...buildRepoPayload(activeProject, prRepo),
        base: prBase.trim() || "HEAD~1",
        head: prHead.trim() || "HEAD",
        src: prSrc.trim() || ".",
        tests: prTests.trim() || "tests",
        intent: prIntent.trim() || undefined,
        run_runtime: prRuntime,
        run_mutation: prMutation,
      });
      setPrResult(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setPrBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Analysis">
      <div className="tl-section-header">
        <div>
          <h2>Semantic &amp; PR Analysis</h2>
          <p className="tl-muted">
            Z3 expression equivalence, refactor verification, runtime domain mining, and PR risk analysis.
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Check Expression Equivalence</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleCheckExpr(e)}>
            <label className="tl-field">
              <span>Old Expression</span>
              <input value={exprOld} onChange={(e) => setExprOld(e.target.value)} required />
            </label>
            <label className="tl-field">
              <span>New Expression</span>
              <input value={exprNew} onChange={(e) => setExprNew(e.target.value)} required />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Variable Types (comma-separated VAR=TYPE)</span>
                <input value={varTypes} onChange={(e) => setVarTypes(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>Int Bound Lo</span>
                <input value={boundLo} onChange={(e) => setBoundLo(e.target.value)} placeholder="optional" />
              </label>
              <label className="tl-field">
                <span>Int Bound Hi</span>
                <input value={boundHi} onChange={(e) => setBoundHi(e.target.value)} placeholder="optional" />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={exprBusy}>
              {exprBusy ? "Checking..." : "Run Check Expr"}
            </button>
          </form>
          {exprResult && (
            <div className="tl-result-box">
              <div className="tl-actions">
                <StatusBadge tone={toneForStatus(exprResult.status)}>{exprResult.status}</StatusBadge>
                {exprResult.solver_backend && (
                  <span className="tl-muted tl-xs">Solver: {exprResult.solver_backend}</span>
                )}
              </div>
              {exprResult.reason && <p className="tl-xs">{exprResult.reason}</p>}
              <JsonBlock title="Semantic Verdict" data={exprResult} />
            </div>
          )}
        </div>

        <div className="tl-card">
          <h3>Verify Refactor</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleVerifyRefactor(e)}>
            <label className="tl-field">
              <span>Repository Path</span>
              <input
                value={refRepo}
                onChange={(e) => setRefRepo(e.target.value)}
                placeholder="/path/to/repo"
              />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Base Rev</span>
                <input value={refBase} onChange={(e) => setRefBase(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>Head Rev</span>
                <input value={refHead} onChange={(e) => setRefHead(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>Src Dir</span>
                <input value={refSrc} onChange={(e) => setRefSrc(e.target.value)} />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={refBusy}>
              {refBusy ? "Verifying..." : "Verify Refactor"}
            </button>
          </form>
          {refItems && (
            <div className="tl-result-box">
              {refItems.length === 0 ? (
                <p className="tl-muted">No callable changes found in range.</p>
              ) : (
                <table className="tl-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Function</th>
                      <th>Classification</th>
                      <th>Verdict</th>
                    </tr>
                  </thead>
                  <tbody>
                    {refItems.map((it, idx) => (
                      <tr key={`${it.file}-${it.function}-${idx}`}>
                        <td className="tl-mono tl-xs">{it.file}</td>
                        <td className="tl-mono tl-xs">{it.function}</td>
                        <td>{it.classification}</td>
                        <td>
                          <StatusBadge tone={toneForStatus(it.verdict?.status)}>
                            {it.verdict?.status || "UNKNOWN"}
                          </StatusBadge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      </div>

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Mine Domains</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleMineDomains(e)}>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Project Path</span>
                <input
                  value={mineProject}
                  onChange={(e) => setMineProject(e.target.value)}
                  placeholder="/path/to/project"
                />
              </label>
              <label className="tl-field">
                <span>Bound Margin</span>
                <input
                  type="number"
                  value={mineMargin}
                  onChange={(e) => setMineMargin(e.target.value)}
                />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={mineBusy}>
              {mineBusy ? "Mining..." : "Mine Domains"}
            </button>
          </form>
          {mineResult && <JsonBlock title="Mined Domain Assumptions" data={mineResult} />}
        </div>

        <div className="tl-card">
          <h3>Pull Request / Merge Request Analysis</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleAnalyzePr(e)}>
            <label className="tl-field">
              <span>PR Repository Path</span>
              <input
                value={prRepo}
                onChange={(e) => setPrRepo(e.target.value)}
                placeholder="/path/to/repo"
              />
            </label>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>PR Base Rev</span>
                <input value={prBase} onChange={(e) => setPrBase(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>PR Head Rev</span>
                <input value={prHead} onChange={(e) => setPrHead(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>PR Src Dir</span>
                <input value={prSrc} onChange={(e) => setPrSrc(e.target.value)} />
              </label>
              <label className="tl-field">
                <span>PR Tests Dir</span>
                <input value={prTests} onChange={(e) => setPrTests(e.target.value)} />
              </label>
            </div>
            <label className="tl-field">
              <span>Intent Contract Path (optional)</span>
              <input
                value={prIntent}
                onChange={(e) => setPrIntent(e.target.value)}
                placeholder="/path/to/intent.json"
              />
            </label>
            <div className="tl-checkbox-row">
              <label className="tl-check">
                <input
                  type="checkbox"
                  checked={prRuntime}
                  onChange={(e) => setPrRuntime(e.target.checked)}
                />
                <span>Run Runtime (--run-runtime)</span>
              </label>
              <label className="tl-check">
                <input
                  type="checkbox"
                  checked={prMutation}
                  onChange={(e) => setPrMutation(e.target.checked)}
                />
                <span>Run Mutation (--run-mutation)</span>
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={prBusy}>
              {prBusy ? "Analyzing PR..." : "Analyze PR"}
            </button>
          </form>
          {prResult && (
            <div className="tl-result-box">
              <div className="tl-actions">
                <StatusBadge tone="info">Investigation: {prResult.investigation_id}</StatusBadge>
                <StatusBadge tone="warn">Findings: {prResult.findings_count}</StatusBadge>
                <StatusBadge tone="danger">Contradictions: {prResult.contradictions_count}</StatusBadge>
              </div>
              <JsonBlock title="PR Analysis Payload" data={prResult} />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
