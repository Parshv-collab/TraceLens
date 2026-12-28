import { FormEvent, useEffect, useState } from "react";
import {
  apiClient,
  FlakinessReportPayload,
  MutationRunResponse,
  SynthTestsResponse,
} from "../api/client";
import {
  buildProjectPayload,
  ErrorBanner,
  formatApiError,
  JsonBlock,
  SectionSharedProps,
  StatusBadge,
} from "./common";

export function MutationSection({ activeProject }: SectionSharedProps) {
  const [projectPath, setProjectPath] = useState(activeProject?.repo_path || "");
  const [srcDir, setSrcDir] = useState(activeProject?.src_dir || ".");
  const [testsDir, setTestsDir] = useState(activeProject?.tests_dir || "tests");
  const [baseRev, setBaseRev] = useState("HEAD");
  const [useAll, setUseAll] = useState(false);
  const [semantic, setSemantic] = useState(true);
  const [jobs, setJobs] = useState("1");
  const [minScore, setMinScore] = useState("");
  const [runner, setRunner] = useState("auto");
  const [mutRes, setMutRes] = useState<MutationRunResponse | null>(null);

  // Test synthesis
  const [framework, setFramework] = useState("pytest");
  const [synthOut, setSynthOut] = useState("");
  const [synthRes, setSynthRes] = useState<SynthTestsResponse | null>(null);

  // Flakiness
  const [flakyRuns, setFlakyRuns] = useState("3");
  const [flakyRunner, setFlakyRunner] = useState("auto");
  const [flakyStaticOnly, setFlakyStaticOnly] = useState(true);
  const [flakyFilter, setFlakyFilter] = useState("");
  const [flakyRes, setFlakyRes] = useState<FlakinessReportPayload | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (activeProject) {
      setProjectPath(activeProject.repo_path);
      setSrcDir(activeProject.src_dir || ".");
      setTestsDir(activeProject.tests_dir || "tests");
    }
  }, [activeProject]);

  const handleRunMutation = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.mutationRun({
        ...buildProjectPayload(activeProject, projectPath),
        src: srcDir.trim() || ".",
        tests: testsDir.trim() || "tests",
        base: baseRev.trim() || "HEAD",
        use_all: useAll,
        jobs: Number(jobs) || 1,
        min_score: minScore.trim() !== "" ? Number(minScore) : null,
        semantic,
        runner,
      });
      setMutRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSynthTests = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.synthTests({
        ...buildProjectPayload(activeProject, projectPath),
        src: srcDir.trim() || ".",
        tests: testsDir.trim() || "tests",
        base: baseRev.trim() || "HEAD",
        use_all: useAll,
        framework,
        out: synthOut.trim() || undefined,
      });
      setSynthRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFlakiness = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiClient.analyzeFlakiness({
        ...buildProjectPayload(activeProject, projectPath),
        tests: testsDir.trim() || "tests",
        runs: Number(flakyRuns) || 3,
        runner: flakyRunner,
        static_only: flakyStaticOnly,
        test_filter: flakyFilter.trim() || undefined,
      });
      setFlakyRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Mutation">
      <div className="tl-section-header">
        <div>
          <h2>Mutation Testing, Test Synthesis &amp; Flakiness</h2>
          <p className="tl-muted">
            Evaluate assertion strength, closed-loop test synthesis, and AST/multi-run flakiness intelligence.
          </p>
        </div>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="tl-card">
        <h3>Target Scope &amp; Mutation Run</h3>
        <form className="tl-form-stack" onSubmit={(e) => void handleRunMutation(e)}>
          <div className="tl-form-grid">
            <label className="tl-field">
              <span>Project Path</span>
              <input value={projectPath} onChange={(e) => setProjectPath(e.target.value)} placeholder="/path/to/project" />
            </label>
            <label className="tl-field">
              <span>Src Dir</span>
              <input value={srcDir} onChange={(e) => setSrcDir(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Tests Dir</span>
              <input value={testsDir} onChange={(e) => setTestsDir(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Base Rev</span>
              <input value={baseRev} onChange={(e) => setBaseRev(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Runner</span>
              <select value={runner} onChange={(e) => setRunner(e.target.value)}>
                <option value="auto">auto</option>
                <option value="pytest">pytest</option>
                <option value="unittest">unittest</option>
              </select>
            </label>
            <label className="tl-field">
              <span>Jobs</span>
              <input type="number" min={1} value={jobs} onChange={(e) => setJobs(e.target.value)} />
            </label>
            <label className="tl-field">
              <span>Min Score (optional)</span>
              <input value={minScore} onChange={(e) => setMinScore(e.target.value)} placeholder="e.g. 80.0" />
            </label>
          </div>
          <div className="tl-checkbox-row">
            <label className="tl-check">
              <input type="checkbox" checked={useAll} onChange={(e) => setUseAll(e.target.checked)} />
              <span>All Files (--all)</span>
            </label>
            <label className="tl-check">
              <input type="checkbox" checked={semantic} onChange={(e) => setSemantic(e.target.checked)} />
              <span>Semantic Equivalence Check (--semantic)</span>
            </label>
          </div>
          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              Run Mutation Testing
            </button>
          </div>
        </form>
        {mutRes && (
          <div className="tl-result-box">
            <div className="tl-actions">
              <StatusBadge tone="info">
                Assertion Score: {String(mutRes.summary?.assertion_killed_score ?? 0)}
              </StatusBadge>
              <span className="tl-muted tl-xs">Mutants: {mutRes.results.length}</span>
            </div>
            <JsonBlock title="Mutation Summary & Results" data={mutRes} />
          </div>
        )}
      </div>

      <div className="tl-grid-2">
        <div className="tl-card">
          <h3>Closed-Loop Test Synthesis</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleSynthTests(e)}>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Framework</span>
                <select value={framework} onChange={(e) => setFramework(e.target.value)}>
                  <option value="pytest">pytest</option>
                  <option value="unittest">unittest</option>
                </select>
              </label>
              <label className="tl-field">
                <span>Output File (optional)</span>
                <input
                  value={synthOut}
                  onChange={(e) => setSynthOut(e.target.value)}
                  placeholder="/tmp/test_synth.py"
                />
              </label>
            </div>
            <button type="submit" className="tl-btn tl-btn-secondary" disabled={busy}>
              Synthesize Tests
            </button>
          </form>
          {synthRes && (
            <div className="tl-result-box">
              <div className="tl-actions">
                <StatusBadge tone="ok">Synthesized: {synthRes.count}</StatusBadge>
                <StatusBadge tone="info">Verified Kills: {synthRes.verified_count}</StatusBadge>
              </div>
              {synthRes.rendered && <pre className="tl-pre">{synthRes.rendered}</pre>}
            </div>
          )}
        </div>

        <div className="tl-card">
          <h3>Flaky-Test &amp; Nondeterminism Analysis (C3)</h3>
          <form className="tl-form-stack" onSubmit={(e) => void handleFlakiness(e)}>
            <div className="tl-form-row">
              <label className="tl-field">
                <span>Runs (1–20)</span>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={flakyRuns}
                  onChange={(e) => setFlakyRuns(e.target.value)}
                />
              </label>
              <label className="tl-field">
                <span>Flakiness Runner</span>
                <select value={flakyRunner} onChange={(e) => setFlakyRunner(e.target.value)}>
                  <option value="auto">auto</option>
                  <option value="pytest">pytest</option>
                  <option value="unittest">unittest</option>
                </select>
              </label>
            </div>
            <label className="tl-field">
              <span>Test Filter (-k)</span>
              <input
                value={flakyFilter}
                onChange={(e) => setFlakyFilter(e.target.value)}
                placeholder="optional expression"
              />
            </label>
            <label className="tl-check">
              <input
                type="checkbox"
                checked={flakyStaticOnly}
                onChange={(e) => setFlakyStaticOnly(e.target.checked)}
              />
              <span>Static AST Scan Only (--static-only)</span>
            </label>
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              Analyze Flakiness
            </button>
          </form>
          {flakyRes && (
            <div className="tl-result-box">
              <div className="tl-actions">
                <StatusBadge tone={flakyRes.findings.some((f) => f.flaky) ? "danger" : "ok"}>
                  Findings: {flakyRes.findings.length}
                </StatusBadge>
                <StatusBadge tone="warn">Static Hints: {flakyRes.static_hints.length}</StatusBadge>
              </div>
              <JsonBlock title="Flakiness Report" data={flakyRes} />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
