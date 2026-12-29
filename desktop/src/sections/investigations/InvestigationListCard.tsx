import { InvestigationSummary } from "../../api/client";
import { StatusBadge, toneForStatus } from "../common";

interface InvestigationListCardProps {
  investigations: InvestigationSummary[];
  onInspect: (invId: string) => void;
}

export function InvestigationListCard({ investigations, onInspect }: InvestigationListCardProps) {
  return (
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
                    onClick={() => onInspect(inv.investigation_id)}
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
  );
}
