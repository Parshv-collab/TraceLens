"""Load Change-Intent Contracts from JSON or Markdown documentation."""

from __future__ import annotations

import json
import pathlib
import re

from tracelens.contracts import ChangeIntentContract, IntentRequirement


def load_intent_contract(path: str) -> ChangeIntentContract:
    """Load a ChangeIntentContract from a .json or .md file."""
    p = pathlib.Path(path)
    text = p.read_text(encoding="utf-8")

    if p.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        # Support Markdown files with a ```json ... ``` intent block.
        m = re.search(r"```json\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
        if not m:
            raise ValueError(f"No ```json``` intent contract block found in {path}")
        data = json.loads(m.group(1))

    reqs = tuple(
        IntentRequirement(
            req_id=str(r["req_id"]),
            description=str(r.get("description", "")),
            target_file=r.get("target_file"),
            target_symbol=r.get("target_symbol"),
            expected_change=r.get("expected_change"),
            postcondition_expr=r.get("postcondition_expr"),
            expected_examples=tuple(r.get("expected_examples", ())),
        )
        for r in data.get("requirements", ())
    )
    return ChangeIntentContract(
        contract_id=str(data.get("contract_id", p.stem)),
        title=str(data.get("title", p.stem)),
        source_doc=str(p),
        requirements=reqs,
    )
