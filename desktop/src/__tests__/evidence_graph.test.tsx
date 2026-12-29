import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { EvidenceGraphCard } from "../sections/investigations/EvidenceGraphCard";

describe("EvidenceGraphCard", () => {
  it("renders interactive SVG nodes, node inspector, and reproducer witness card", () => {
    const detail = {
      nodes: [
        { node_id: "SRC-1", kind: "source_change", label: "pricing.py", summary: "Changed >= to >" },
        { node_id: "SEM-1", kind: "semantic_verdict", label: "calculate_discount", summary: "Witness price=100" },
      ],
      edges: [{ source_id: "SRC-1", target_id: "SEM-1", relation: "triggers" }],
      reproducers: [
        {
          id: "REPRO-0001",
          file: "pricing.py",
          function: "calculate_discount",
          verified_witness: { price: 100 },
          old_outcome: "20",
          new_outcome: "0",
          impacted_callers: ["checkout.py:total"],
          patch_suggestion: "- return 0\n+ return 20",
          repro_script: "assert calculate_discount(price=100) == 20",
        },
      ],
    };

    render(<EvidenceGraphCard detail={detail} />);
    expect(screen.getByRole("img", { name: "Interactive Evidence Graph" })).toBeTruthy();
    expect(screen.getByText(/REPRO-0001: pricing.py::calculate_discount/)).toBeTruthy();
    expect(screen.getByText(/Witness: \{"price":100\}/)).toBeTruthy();

    fireEvent.click(screen.getByText("calculate_discount"));
    expect(screen.getByText("SEM-1")).toBeTruthy();
  });
});
