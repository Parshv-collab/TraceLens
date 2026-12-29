import { useState } from "react";
import { JsonBlock } from "../common";

interface EvidenceNodeItem {
  node_id?: string;
  kind?: string;
  label?: string;
  summary?: string;
  epistemic_status?: string;
}

interface EvidenceEdgeItem {
  source_id?: string;
  target_id?: string;
  relation?: string;
}

interface ReproducerItem {
  id?: string;
  file?: string;
  function?: string;
  verified_witness?: Record<string, unknown>;
  old_outcome?: unknown;
  new_outcome?: unknown;
  impacted_callers?: string[];
  repro_script?: string;
  patch_suggestion?: string;
}

const KIND_COLOR: Record<string, string> = {
  source_change: "#38bdf8",
  semantic_verdict: "#a78bfa",
  replay_outcome: "#f59e0b",
  mutation_result: "#f472b6",
  commit_origin: "#34d399",
  synthesized_test: "#22c55e",
};

function nodeColor(kind?: string): string {
  return (kind && KIND_COLOR[kind.toLowerCase()]) || "#60a5fa";
}

export function EvidenceGraphCard({ detail }: { detail: Record<string, unknown> }) {
  const nodes = (Array.isArray(detail.nodes) ? detail.nodes : []) as EvidenceNodeItem[];
  const edges = (Array.isArray(detail.edges) ? detail.edges : []) as EvidenceEdgeItem[];
  const reproducers = (Array.isArray(detail.reproducers) ? detail.reproducers : []) as ReproducerItem[];
  const visibleNodes = nodes.slice(0, 12);
  const [selectedIdx, setSelectedIdx] = useState<number>(0);

  const coords = visibleNodes.map((_, i) => ({
    x: 24 + (i % 4) * 185,
    y: 22 + Math.floor(i / 4) * 76,
  }));
  const idToIndex = new Map<string, number>();
  visibleNodes.forEach((n, i) => {
    if (n.node_id) idToIndex.set(n.node_id, i);
  });
  const selectedNode = visibleNodes[selectedIdx];

  return (
    <div className="tl-card">
      <div className="tl-card-header">
        <h3>Interactive Evidence Graph &amp; Witness Replay</h3>
        <span className="tl-muted">
          {nodes.length} nodes · {edges.length} edges · {reproducers.length} reproducers
        </span>
      </div>

      {visibleNodes.length > 0 ? (
        <div className="tl-graph-wrap">
          <svg
            viewBox={`0 0 760 ${Math.max(120, Math.ceil(visibleNodes.length / 4) * 78 + 24)}`}
            className="tl-evidence-svg"
            role="img"
            aria-label="Interactive Evidence Graph"
          >
            {edges.map((e, idx) => {
              const s = e.source_id ? idToIndex.get(e.source_id) : undefined;
              const t = e.target_id ? idToIndex.get(e.target_id) : undefined;
              if (s === undefined || t === undefined) return null;
              return (
                <line
                  key={`${e.source_id}-${e.target_id}-${idx}`}
                  x1={coords[s].x + 80}
                  y1={coords[s].y + 22}
                  x2={coords[t].x + 80}
                  y2={coords[t].y + 22}
                  stroke="#475569"
                  strokeWidth={1.5}
                />
              );
            })}
            {visibleNodes.map((n, idx) => {
              const { x, y } = coords[idx];
              const active = idx === selectedIdx;
              const color = nodeColor(n.kind);
              return (
                <g
                  key={n.node_id || idx}
                  onClick={() => setSelectedIdx(idx)}
                  style={{ cursor: "pointer" }}
                >
                  <rect
                    x={x}
                    y={y}
                    width={160}
                    height={44}
                    rx={8}
                    fill="#0f172a"
                    stroke={active ? "#f8fafc" : color}
                    strokeWidth={active ? 2.2 : 1.4}
                  />
                  <text x={x + 10} y={y + 18} fill={color} fontSize={10} fontWeight={700}>
                    {(n.kind || "evidence").slice(0, 20)}
                  </text>
                  <text x={x + 10} y={y + 34} fill="#e2e8f0" fontSize={11}>
                    {(n.label || n.node_id || "node").slice(0, 22)}
                  </text>
                </g>
              );
            })}
          </svg>
          {selectedNode && (
            <div className="tl-node-inspector">
              <strong>{selectedNode.node_id || "Node"}</strong> ({selectedNode.kind || "unknown"}
              {selectedNode.epistemic_status ? ` · ${selectedNode.epistemic_status}` : ""})
              <div className="tl-muted">{selectedNode.summary || selectedNode.label || "No summary"}</div>
            </div>
          )}
        </div>
      ) : (
        <p className="tl-muted">No evidence graph nodes recorded for this investigation.</p>
      )}

      {reproducers.map((r, i) => (
        <div key={r.id || i} className="tl-repro-box">
          <div className="tl-card-header">
            <strong>
              {r.id}: {r.file}::{r.function}
            </strong>
            <span className="tl-badge-warn">
              Witness: {JSON.stringify(r.verified_witness)}
            </span>
          </div>
          <div className="tl-grid-2">
            <div>
              <div className="tl-muted">Old Outcome (v1)</div>
              <code>{String(r.old_outcome)}</code>
            </div>
            <div>
              <div className="tl-muted">New Outcome (v2)</div>
              <code>{String(r.new_outcome)}</code>
            </div>
          </div>
          {r.impacted_callers && r.impacted_callers.length > 0 && (
            <div className="tl-muted">
              Impacted Callers: {r.impacted_callers.join(", ")}
            </div>
          )}
          {r.patch_suggestion && <pre className="tl-code-mini">{r.patch_suggestion}</pre>}
          {r.repro_script && <pre className="tl-code-mini">{r.repro_script}</pre>}
        </div>
      ))}

      <details>
        <summary style={{ cursor: "pointer" }}>Raw Investigation JSON</summary>
        <JsonBlock data={detail} />
      </details>
    </div>
  );
}
