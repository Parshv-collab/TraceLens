"""Load Change-Intent Contracts from JSON or Markdown documentation."""

from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any

from tracelens.contracts import ChangeIntentContract, IntentRequirement


def _check_parts_no_escaping_symlinks(
    parts: tuple[str, ...],
    start_cur: str,
    raw_path: str,
    *,
    is_abs: bool,
) -> None:
    cur = start_cur
    rest = parts[1:] if is_abs else parts
    for part in rest:
        if part in (".", ".."):
            cur = os.path.join(cur, part)
            continue
        parent = cur
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            parent_real = os.path.realpath(parent)
            target_real = os.path.realpath(cur)
            if os.path.commonpath([parent_real, target_real]) != parent_real:
                raise ValueError(f"Intent contract path contains symlink escaping parent directory: {raw_path}")


def _validate_contract_path(path: str) -> pathlib.Path:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Intent contract path must be a non-empty string.")
    if "\x00" in path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ValueError(f"Intent contract path contains invalid control characters: {path!r}")

    raw_parts = pathlib.Path(path).parts
    if os.path.isabs(path):
        _check_parts_no_escaping_symlinks(raw_parts, raw_parts[0], path, is_abs=True)
    else:
        _check_parts_no_escaping_symlinks(raw_parts, os.path.realpath(os.getcwd()), path, is_abs=False)

    abs_path = os.path.abspath(path)
    abs_parts = pathlib.Path(abs_path).parts
    _check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], path, is_abs=True)

    return pathlib.Path(path)


def _extract_markdown_contract(text: str, path: str) -> dict[str, Any]:
    """Scan all ```json ... ``` blocks in Markdown and return the contract JSON dict."""
    fallback: dict[str, Any] | None = None
    for m in re.finditer(r"```json\s*(.*?)\s*```", text, flags=re.DOTALL | re.IGNORECASE):
        raw_block = m.group(1).strip()
        if not raw_block:
            continue
        try:
            parsed = json.loads(raw_block)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        if "requirements" in parsed:
            return parsed
        if fallback is None and "contract_id" in parsed:
            fallback = parsed
    if fallback is not None:
        return fallback
    raise ValueError(f"No valid ```json``` intent contract block found in {path}")


def load_intent_contract(path: str) -> ChangeIntentContract:
    """Load a ChangeIntentContract from a .json or .md file."""
    p = _validate_contract_path(path)
    text = p.read_text(encoding="utf-8")

    if p.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        data = _extract_markdown_contract(text, path)

    if not isinstance(data, dict):
        raise ValueError(f"Intent contract root must be a JSON object in {path}")

    reqs_raw = data.get("requirements")
    if not isinstance(reqs_raw, list):
        raise ValueError(f"Intent contract 'requirements' must be a list in {path}")

    parsed_reqs: list[IntentRequirement] = []
    for idx, r in enumerate(reqs_raw):
        if not isinstance(r, dict):
            raise ValueError(f"Requirement[{idx}] must be a JSON object in {path}")
        req_id = r.get("req_id")
        if not isinstance(req_id, str) or not req_id.strip():
            raise ValueError(f"Requirement[{idx}] must have a non-empty string 'req_id' in {path}")
        exp_change = r.get("expected_change")
        if exp_change is not None and not isinstance(exp_change, bool):
            raise ValueError(f"Requirement '{req_id}' field 'expected_change' must be a bool or null")
        examples_raw = r.get("expected_examples")
        if examples_raw is None:
            examples: tuple[dict[str, Any], ...] = ()
        elif isinstance(examples_raw, list) and all(isinstance(ex, dict) for ex in examples_raw):
            examples = tuple(examples_raw)
        else:
            raise ValueError(f"Requirement '{req_id}' field 'expected_examples' must be a list of objects")

        parsed_reqs.append(
            IntentRequirement(
                req_id=req_id.strip(),
                description=str(r.get("description", "")),
                target_file=str(r["target_file"]) if r.get("target_file") is not None else None,
                target_symbol=str(r["target_symbol"]) if r.get("target_symbol") is not None else None,
                expected_change=exp_change,
                postcondition_expr=str(r["postcondition_expr"]) if r.get("postcondition_expr") is not None else None,
                expected_examples=examples,
            )
        )

    return ChangeIntentContract(
        contract_id=str(data.get("contract_id", p.stem)),
        title=str(data.get("title", p.stem)),
        source_doc=str(p),
        requirements=tuple(parsed_reqs),
    )
