import { FormEvent, useEffect, useState } from "react";
import { CapsuleExportResponse, CapsuleReplayResponse, ProjectRecord } from "../../api/client";
import { JsonBlock } from "../common";

interface CapsulesCardProps {
  activeProject?: ProjectRecord | null;
  capInvId: string;
  onCapInvIdChange: (val: string) => void;
  capBusy: boolean;
  capExportRes: CapsuleExportResponse | null;
  capReplayRes: CapsuleReplayResponse | null;
  onExport: (outPath: string) => Promise<boolean>;
  onReplay: (capsulePath: string, authorizeExec: boolean, repoRoot: string) => Promise<void>;
}

export function CapsulesCard({
  activeProject, capInvId, onCapInvIdChange, capBusy, capExportRes, capReplayRes, onExport, onReplay,
}: CapsulesCardProps) {
  const [capOutPath, setCapOutPath] = useState("");
  const [capReplayPath, setCapReplayPath] = useState("");
  const [capReplayRepo, setCapReplayRepo] = useState(activeProject?.repo_path || "");
  const [authorizeExec, setAuthorizeExec] = useState(false);

  useEffect(() => {
    if (activeProject) setCapReplayRepo(activeProject.repo_path);
  }, [activeProject]);

  const handleExport = async (e: FormEvent) => {
    e.preventDefault();
    if (await onExport(capOutPath)) {
      setCapReplayPath(capOutPath.trim());
    }
  };

  const handleReplay = (e: FormEvent) => {
    e.preventDefault();
    void onReplay(capReplayPath, authorizeExec, capReplayRepo);
  };

  return (
    <div className="tl-card">
      <h3>Investigation Capsules (Export &amp; Replay)</h3>
      <form className="tl-form-stack" onSubmit={(e) => void handleExport(e)}>
        <label className="tl-field">
          <span>Investigation ID</span>
          <input value={capInvId} onChange={(e) => onCapInvIdChange(e.target.value)} placeholder="INV-..." required />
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
      <form className="tl-form-stack" onSubmit={handleReplay}>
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
          <input type="checkbox" checked={authorizeExec} onChange={(e) => setAuthorizeExec(e.target.checked)} />
          <span>Authorize test execution (authorize_exec)</span>
        </label>
        <button type="submit" className="tl-btn tl-btn-primary" disabled={capBusy}>
          Replay Capsule
        </button>
      </form>
      {capReplayRes && <JsonBlock title="Capsule Replay Result" data={capReplayRes} />}
    </div>
  );
}
