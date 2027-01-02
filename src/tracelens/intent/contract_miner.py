"""Conservative non-test expectation and contract evidence extraction (Phase D4)."""

from __future__ import annotations

import ast
import doctest
import re
from dataclasses import dataclass
from typing import Any, Sequence

from tracelens.contracts import (
    ChangeIntentContract,
    InputOrigin,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation.graph import _norm_file, _symbols_match

_INTERNAL_CRASH_EXCS: frozenset[str] = frozenset(
    {
        "ZeroDivisionError",
        "KeyError",
        "IndexError",
        "AttributeError",
        "UnboundLocalError",
        "RecursionError",
        "ArithmeticError",
        "LookupError",
    }
)
_TRUSTED_INFERRED_REASONS: tuple[str, ...] = (
    "repo_call_site_arg:",
    "param_default_seed",
    "ast_boundary:",
    "ast_collection_probe:",
    "cfg_guard_z3",
    "env_probe:",
    "two_step_",
)
_REJECTED_PROBE_MARKERS: tuple[str, ...] = (
    "cross_type_probe:",
    "ast_proxy_probe",
    "ast_delimiter_malformed",
    "ast_overflow_probe",
)
_RAISES_RE = re.compile(r"(?im)(?::raises?\s+|^\s*raises:\s*|raises?\s+)([A-Za-z_][A-Za-z0-9_.]*)")


@dataclass(frozen=True)
class ExpectationEvidence:
    """Single auditable expectation finding linked to provenance and repeatability."""

    file: str
    symbol: str
    kind: str  # explicit_contract | docstring_example | inline_invariant | crash_asymmetry_with_domain
    origin: InputOrigin
    applicable: bool
    verified: bool
    violated: bool
    summary: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "symbol": self.symbol,
            "kind": self.kind,
            "origin": self.origin.value,
            "applicable": self.applicable,
            "verified": self.verified,
            "violated": self.violated,
            "summary": self.summary,
            "detail": self.detail,
        }


def _find_fn_ast(src: str | None, symbol: str | None) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    if not src or not symbol:
        return None
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return None
    clean = symbol.split(":", 1)[-1]
    if "." in clean:
        cname, mname = clean.split(".", 1)
        for node in mod.body:
            if isinstance(node, ast.ClassDef) and node.name == cname:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == mname:
                        return item
    short = clean.rsplit(".", 1)[-1]
    for node in ast.walk(mod):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == short:
            return node
    return None


def _exc_type_name(exc_str: str | None) -> str:
    if not exc_str:
        return ""
    head = str(exc_str).split(":", 1)[0].strip()
    return head.rsplit(".", 1)[-1]


def _documented_raises(doc: str | None) -> set[str]:
    if not doc:
        return set()
    found: set[str] = set()
    for m in _RAISES_RE.finditer(doc):
        found.add(m.group(1).rsplit(".", 1)[-1])
    if "raises:" in doc.lower():
        for tok in re.findall(r"\b([A-Z][A-Za-z0-9_]*(?:Error|Exception|Warning))\b", doc):
            found.add(tok)
    return found


def _explicitly_raises_in_ast(fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None, exc_type: str) -> bool:
    if fn_node is None or not exc_type:
        return False
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Raise) and node.exc is not None:
            r_src = ast.unparse(node.exc)
            r_head = r_src.split("(", 1)[0].rsplit(".", 1)[-1].strip()
            if r_head == exc_type or exc_type in r_head:
                return True
    return False


def _has_valid_domain_provenance(verdict: SemanticVerdict) -> bool:
    if verdict.input_origin == InputOrigin.UNEXECUTABLE:
        return False
    reason = str(verdict.reason or "")
    if any(marker in reason for marker in _REJECTED_PROBE_MARKERS):
        return False
    if "(class invariants not proven)" in reason and verdict.input_origin != InputOrigin.EXPLICIT_CONTRACT:
        return False
    if verdict.input_origin in (
        InputOrigin.EXPLICIT_CONTRACT,
        InputOrigin.RUNTIME_OBSERVED,
        InputOrigin.TYPE_ANNOTATION,
    ):
        return True
    return any(tag in reason for tag in _TRUSTED_INFERRED_REASONS)


def _is_stable_divergence(verdict: SemanticVerdict) -> bool:
    if verdict.status != VerdictStatus.DIFFERENT or verdict.verified_witness is None:
        return False
    if verdict.replay_outcome is None or not verdict.replay_outcome.diverged:
        return False
    nondet = verdict.nondeterminism or {}
    if nondet:
        return str(nondet.get("stability") or "") == "stable_different"
    return True


def _check_doctest_expectation(
    fn_new: ast.FunctionDef | ast.AsyncFunctionDef | None,
    fn_old: ast.FunctionDef | ast.AsyncFunctionDef | None,
    verdict: SemanticVerdict,
    vf: str,
    sym: str,
) -> ExpectationEvidence | None:
    doc = (
        (ast.get_docstring(fn_new) if fn_new is not None else None)
        or (ast.get_docstring(fn_old) if fn_old is not None else None)
        or ""
    )
    if ">>>" not in doc or verdict.verified_witness is None or verdict.replay_outcome is None:
        return None
    parser = doctest.DocTestParser()
    examples = [ex for ex in parser.parse(doc) if isinstance(ex, doctest.Example)]
    if not examples:
        return None
    short = sym.rsplit(".", 1)[-1]
    for ex in examples:
        src_line = ex.source.strip()
        if not src_line.startswith(f"{short}(") and f".{short}(" not in src_line:
            continue
        try:
            call_ast = ast.parse(src_line, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(call_ast, ast.Call):
            continue
        want_txt = ex.want.strip()
        if not want_txt:
            continue
        # Match keyword or literal single/multi args against witness cleanly
        kw_map: dict[str, Any] = {}
        try:
            for kw in call_ast.keywords:
                if kw.arg:
                    kw_map[kw.arg] = ast.literal_eval(kw.value)
            pos_vals = [ast.literal_eval(a) for a in call_ast.args]
        except Exception:
            continue
        param_names = [a.arg for a in (*((fn_new or fn_old).args.posonlyargs), *((fn_new or fn_old).args.args))]
        if (fn_new or fn_old).name and "." in sym and param_names and param_names[0] in ("self", "cls"):
            param_names = param_names[1:]
        cand_map = {**{p: v for p, v in zip(param_names, pos_vals)}, **kw_map}
        if not cand_map or cand_map != verdict.verified_witness:
            continue
        ro = verdict.replay_outcome
        if ro.new_exception is not None:
            viol = not want_txt.startswith("Traceback")
            return ExpectationEvidence(
                file=vf, symbol=sym, kind="docstring_example", origin=InputOrigin.EXPLICIT_CONTRACT,
                applicable=True, verified=True, violated=viol,
                summary=f"docstring example '{src_line}' expected {want_txt!r} but raised {ro.new_exception}",
            )
        if ro.new_value_repr is not None and ro.new_value_repr != want_txt:
            return ExpectationEvidence(
                file=vf, symbol=sym, kind="docstring_example", origin=InputOrigin.EXPLICIT_CONTRACT,
                applicable=True, verified=True, violated=True,
                summary=f"docstring example '{src_line}' expected {want_txt!r}, observed {ro.new_value_repr}",
            )
    return None


def _evaluate_intent_assessment(
    verdict: SemanticVerdict,
    vf: str,
    sym: str,
    intent_assessments: Sequence[Any],
) -> ExpectationEvidence | None:
    for raw in intent_assessments:
        ia = raw if isinstance(raw, dict) else (raw.to_dict() if hasattr(raw, "to_dict") else {})
        if (_norm_file(ia.get("file")) or ia.get("file")) != vf:
            continue
        if not _symbols_match(ia.get("symbol"), sym, allow_method_co_name=True):
            continue
        cls_val = str(ia.get("classification") or "").lower()
        violated_checks = list(ia.get("violated_checks") or ())
        if cls_val in ("potential_unintended_regression", "requirement_conflict") and violated_checks:
            return ExpectationEvidence(
                file=vf, symbol=sym, kind="explicit_contract", origin=InputOrigin.EXPLICIT_CONTRACT,
                applicable=True, verified=True, violated=True,
                summary=f"explicit intent contract violated ({'; '.join(str(x) for x in violated_checks[:2])})",
                detail=str(ia.get("explanation") or ""),
            )
    return None


def evaluate_expectation_for_verdict(
    verdict: SemanticVerdict,
    meta: dict[str, Any],
    *,
    intent_assessments: Sequence[Any] = (),
    old_files: dict[str, str] | None = None,
    new_files: dict[str, str] | None = None,
    active_contract: ChangeIntentContract | None = None,
) -> list[ExpectationEvidence]:
    """Extract conservative, provenance-preserving expectation violations for a single verdict."""
    del active_contract
    vf = _norm_file(meta.get("file")) or "<unknown>"
    sym = str(meta.get("symbol") or meta.get("context") or "<unknown>")
    out: list[ExpectationEvidence] = []

    ia_ev = _evaluate_intent_assessment(verdict, vf, sym, intent_assessments)
    if ia_ev is not None:
        out.append(ia_ev)

    if not _is_stable_divergence(verdict):
        return out

    old_src = (old_files or {}).get(vf) or (old_files or {}).get(str(meta.get("file") or ""))
    new_src = (new_files or {}).get(vf) or (new_files or {}).get(str(meta.get("file") or ""))
    fn_old = _find_fn_ast(old_src, sym)
    fn_new = _find_fn_ast(new_src, sym)

    dt_ev = _check_doctest_expectation(fn_new, fn_old, verdict, vf, sym)
    if dt_ev is not None:
        out.append(dt_ev)

    ro = verdict.replay_outcome
    if ro is None or not _has_valid_domain_provenance(verdict):
        return out

    # Valid-domain internal crash or inline assertion failure while pre-change execution succeeded cleanly
    if ro.old_exception is None and ro.new_exception is not None:
        exc_name = _exc_type_name(ro.new_exception)
        doc_raises = _documented_raises(ast.get_docstring(fn_new) if fn_new is not None else None)
        explicit_raise = _explicitly_raises_in_ast(fn_new, exc_name)
        if exc_name == "AssertionError" and exc_name not in doc_raises:
            out.append(
                ExpectationEvidence(
                    file=vf, symbol=sym, kind="inline_invariant", origin=verdict.input_origin,
                    applicable=True, verified=True, violated=True,
                    summary=f"inline assertion invariant failed on {verdict.verified_witness} ({ro.new_exception})",
                )
            )
        elif exc_name in _INTERNAL_CRASH_EXCS and exc_name not in doc_raises and not explicit_raise:
            out.append(
                ExpectationEvidence(
                    file=vf, symbol=sym, kind="crash_asymmetry_with_domain", origin=verdict.input_origin,
                    applicable=True, verified=True, violated=True,
                    summary=(
                        f"unhandled internal {exc_name} introduced on {verdict.input_origin.value} input "
                        f"{verdict.verified_witness} (previous returned {ro.old_value_repr})"
                    ),
                )
            )
    return out
