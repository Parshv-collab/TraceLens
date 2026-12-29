import { useState } from "react";
import { ErrorBanner, JsonBlock, SectionSharedProps } from "./common";
import { CapsulesCard } from "./investigations/CapsulesCard";
import { InvestigationListCard } from "./investigations/InvestigationListCard";
import { RunInvestigationForm } from "./investigations/RunInvestigationForm";
import { RunInvestigationInput, useInvestigations } from "./investigations/useInvestigations";

export function InvestigationsSection({ activeProject }: SectionSharedProps) {
  const [base, setBase] = useState("HEAD~1");
  const [head, setHead] = useState("HEAD");
  const [capInvId, setCapInvId] = useState("");
  const {
    investigations, selectedDetail, error, setError, loadingList, runBusy, capBusy,
    capExportRes, capReplayRes, loadInvestigations, runInvestigation, inspectInvestigation,
    exportCapsule, replayCapsule,
  } = useInvestigations(activeProject);

  const handleRun = async (input: RunInvestigationInput) => {
    const newId = await runInvestigation(input);
    if (newId) setCapInvId(newId);
  };

  const handleInspect = (invId: string) => {
    setCapInvId(invId);
    void inspectInvestigation(invId);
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
      <RunInvestigationForm
        activeProject={activeProject}
        base={base}
        head={head}
        onBaseChange={setBase}
        onHeadChange={setHead}
        busy={runBusy}
        onSubmit={handleRun}
      />
      <div className="tl-grid-2">
        <InvestigationListCard investigations={investigations} onInspect={handleInspect} />
        <CapsulesCard
          activeProject={activeProject}
          capInvId={capInvId}
          onCapInvIdChange={setCapInvId}
          capBusy={capBusy}
          capExportRes={capExportRes}
          capReplayRes={capReplayRes}
          onExport={(outPath) => exportCapsule(capInvId, outPath, base, head)}
          onReplay={replayCapsule}
        />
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
