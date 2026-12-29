import { FormEvent, useEffect, useState } from "react";
import { ProjectRecord } from "../../api/client";
import type { RunInvestigationInput } from "./useInvestigations";

interface RunInvestigationFormProps {
  activeProject?: ProjectRecord | null;
  base: string;
  head: string;
  onBaseChange: (val: string) => void;
  onHeadChange: (val: string) => void;
  busy: boolean;
  onSubmit: (input: RunInvestigationInput) => Promise<void>;
}

export function RunInvestigationForm({
  activeProject, base, head, onBaseChange, onHeadChange, busy, onSubmit,
}: RunInvestigationFormProps) {
  const [repo, setRepo] = useState(activeProject?.repo_path || "");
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

  useEffect(() => {
    if (activeProject) {
      setRepo(activeProject.repo_path);
      setSrc(activeProject.src_dir || ".");
      setTests(activeProject.tests_dir || "tests");
    }
  }, [activeProject]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void onSubmit({
      repo, base, head, src, tests, entry, intent, exportCapPath, maxCommits,
      readOnly, checkDrift, includeFlakiness, runFlakiness, includeDependencies,
      runRuntime, runMutation, synthTests, bisect,
    });
  };

  return (
    <div className="tl-card">
      <h3>Run Investigation</h3>
      <form className="tl-form-stack" onSubmit={handleSubmit}>
        <div className="tl-form-grid">
          <label className="tl-field">
            <span>Repository Path</span>
            <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="/path/to/repo" />
          </label>
          <label className="tl-field">
            <span>Base Revision</span>
            <input value={base} onChange={(e) => onBaseChange(e.target.value)} />
          </label>
          <label className="tl-field">
            <span>Head Revision</span>
            <input value={head} onChange={(e) => onHeadChange(e.target.value)} />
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
            <input value={exportCapPath} onChange={(e) => setExportCapPath(e.target.value)} placeholder="/tmp/out.tlcapsule.json" />
          </label>
          <label className="tl-field">
            <span>Max Commits</span>
            <input type="number" value={maxCommits} onChange={(e) => setMaxCommits(e.target.value)} />
          </label>
        </div>
        <div className="tl-checkbox-row">
          {[
            ["Read-only (--read-only)", readOnly, setReadOnly],
            ["Check Drift (--check-drift)", checkDrift, setCheckDrift],
            ["Static Flakiness (--include-flakiness)", includeFlakiness, setIncludeFlakiness],
            ["Run Flakiness (--run-flakiness)", runFlakiness, setRunFlakiness],
            ["Dependencies (--include-dependencies)", includeDependencies, setIncludeDependencies],
            ["Run Runtime (--run-runtime)", runRuntime, setRunRuntime],
            ["Run Mutation (--run-mutation)", runMutation, setRunMutation],
            ["Synth Tests (--synth-tests)", synthTests, setSynthTests],
            ["Semantic Bisect (--bisect)", bisect, setBisect],
          ].map(([label, checked, setter]) => (
            <label key={String(label)} className="tl-check">
              <input
                type="checkbox"
                checked={Boolean(checked)}
                onChange={(e) => (setter as (v: boolean) => void)(e.target.checked)}
              />
              <span>{String(label)}</span>
            </label>
          ))}
        </div>
        <div className="tl-form-actions">
          <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
            {busy ? "Running Investigation..." : "Run Investigation"}
          </button>
        </div>
      </form>
    </div>
  );
}
