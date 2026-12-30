"""AI Refactor Verifier & Silent-Bug Detector (Department F)."""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass
from typing import Any, Sequence

from tracelens.contracts import (
    DomainAssumption,
    MutantStatus,
    MutationResult,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation.graph import (
    _norm_file,
    _parse_runtime_comparison_refs,
    _symbols_match,
)
from tracelens.runtime.domain_miner import mine_project_domains
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.function_lift import compare_functions
from tracelens.source.git_scope import changed_lines, get_file_at_revision


@dataclass(frozen=True)
class RefactorVerificationItem:
    """Verification verdict for a single refactored function or method across two revisions."""

    file: str
    function_name: str
    classification: str  # EQUIVALENT_REFACTOR | SILENT_BUG_DETECTED | INTENTIONAL_CHANGE | UNKNOWN | UNSUPPORTED
    verdict: SemanticVerdict
    uncertainty: tuple[str, ...] = ()


def _extract_functions_with_spans(src: str) -> dict[str, tuple[int, int, str]]:
    """Extract top-level functions and ClassName.method callables with (lineno, end_lineno, src)."""
    out: dict[str, tuple[int, int, str]] = {}
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return out
    lines = src.splitlines(keepends=True)

    def _walk(stmts: list[ast.stmt], scope: str) -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qn = f"{scope}.{node.name}" if scope else node.name
                dec_lines = [d.lineno for d in node.decorator_list] if node.decorator_list else []
                start = min([node.lineno, *dec_lines])
                end = getattr(node, "end_lineno", node.lineno) or node.lineno
                raw = "".join(lines[start - 1 : end])
                snippet = textwrap.dedent(raw) if scope else raw
                out[qn] = (start, end, snippet)
            elif isinstance(node, ast.ClassDef):
                qn = f"{scope}.{node.name}" if scope else node.name
                _walk(node.body, qn)

    _walk(tree.body, "")
    return out


def _extract_functions_map(src: str) -> dict[str, str]:
    return {k: v[2] for k, v in _extract_functions_with_spans(src).items()}


def _is_symbol_in_tested_set(rel_path: str, fn_name: str, tested_symbols: set[str]) -> bool:
    nf = _norm_file(rel_path) or rel_path
    bare = fn_name.rsplit(".", 1)[-1]
    candidates = {
        fn_name,
        f"{nf}:{fn_name}",
        f"{rel_path}:{fn_name}",
        f"{nf}:{bare}",
        f"{rel_path}:{bare}",
    }
    return any(c in tested_symbols for c in candidates)


def verify_refactor(
    repo_root: str,
    base_rev: str = "HEAD~1",
    head_rev: str = "HEAD",
    src: str = ".",
    use_mined_domains: bool = True,
    *,
    tested_symbols: set[str] | None = None,
    mutation_results: Sequence[MutationResult] | None = None,
    runtime_comparison: dict[str, Any] | None = None,
    assumptions: DomainAssumption | None = None,
) -> list[RefactorVerificationItem]:
    """Compare changed functions and class methods across base_rev..head_rev."""
    changes = changed_lines(repo_root, base=base_rev, src=src, head=head_rev, include_deletions=True)
    mined = mine_project_domains(repo_root) if use_mined_domains else {}
    sb = OsSandbox()
    items: list[RefactorVerificationItem] = []

    runtime_refs = _parse_runtime_comparison_refs(runtime_comparison) if runtime_comparison else []
    runtime_labels = set((runtime_comparison or {}).get("labels") or ())
    has_runtime_regression_label = bool(runtime_labels & {"Potential regression"})

    for rel_path in sorted(changes):
        norm_rel = _norm_file(rel_path) or rel_path
        old_src = get_file_at_revision(repo_root, base_rev, rel_path)
        new_src = get_file_at_revision(repo_root, head_rev, rel_path)
        if old_src is None or new_src is None:
            continue
        old_fns = _extract_functions_with_spans(old_src)
        new_fns = _extract_functions_with_spans(new_src)

        for fn_name, (n_start, n_end, new_fn_src) in sorted(new_fns.items()):
            if fn_name not in old_fns or old_fns[fn_name][2] == new_fn_src:
                continue
            bare_fn = fn_name.rsplit(".", 1)[-1]
            dom: DomainAssumption | None = (
                assumptions
                or mined.get(f"{rel_path}:{fn_name}")
                or mined.get(f"{norm_rel}:{fn_name}")
                or mined.get(f"{rel_path}:{bare_fn}")
                or mined.get(f"{norm_rel}:{bare_fn}")
            )
            verdict = compare_functions(old_fns[fn_name][2], new_fn_src, assumptions=dom)
            if verdict.status == VerdictStatus.UNSUPPORTED and "." not in fn_name:
                verdict = compare_callables_sandboxed(old_src, new_src, func_name=fn_name, assumptions=dom, sandbox=sb)
            uncertainty: list[str] = []

            if verdict.status == VerdictStatus.DIFFERENT:
                has_corroboration_inputs = (
                    tested_symbols is not None
                    or mutation_results is not None
                    or runtime_comparison is not None
                )
                if not has_corroboration_inputs:
                    cls = "SILENT_BUG_DETECTED"
                else:
                    # Check runtime regression on this exact (file, symbol)
                    rt_hit = any(
                        rf == norm_rel
                        and (
                            (rs and _symbols_match(fn_name, rs, allow_method_co_name=True))
                            or (rln is not None and n_start <= rln <= n_end)
                        )
                        for rf, rs, rln, _ in runtime_refs
                    )
                    rt_reg = has_runtime_regression_label and (rt_hit or not runtime_refs)

                    # Check mutation evidence on this exact (file, span)
                    fn_muts = [
                        mr
                        for mr in (mutation_results or ())
                        if (_norm_file(mr.site.file) == norm_rel and n_start <= mr.site.lineno <= n_end)
                    ]
                    killed_muts = [mr for mr in fn_muts if mr.status == MutantStatus.KILLED]
                    survived_diff_muts = [
                        mr
                        for mr in fn_muts
                        if mr.status == MutantStatus.SURVIVED
                        and mr.semantic_verdict is not None
                        and mr.semantic_verdict.status == VerdictStatus.DIFFERENT
                    ]

                    in_tested = (
                        _is_symbol_in_tested_set(rel_path, fn_name, tested_symbols)
                        if tested_symbols is not None
                        else False
                    )
                    if rt_reg or survived_diff_muts:
                        cls = "SILENT_BUG_DETECTED"
                        if rt_reg:
                            uncertainty.append("Corroborated by runtime regression observation.")
                        if survived_diff_muts:
                            uncertainty.append("Surviving semantic-diverging mutant on altered symbol.")
                    elif in_tested or (killed_muts and not survived_diff_muts):
                        cls = "INTENTIONAL_CHANGE"
                        uncertainty.append(
                            "Behavioural difference corroborated by covering/killing tests without runtime regression."
                        )
                    else:
                        cls = "SILENT_BUG_DETECTED"
                        uncertainty.append("No test/mutation corroboration for behavioural change.")
            elif verdict.status == VerdictStatus.EQUIVALENT:
                cls = "EQUIVALENT_REFACTOR"
            elif verdict.status == VerdictStatus.UNSUPPORTED:
                cls = "UNSUPPORTED"
                uncertainty.append(verdict.reason)
            else:
                cls = "UNKNOWN"
                uncertainty.append(verdict.reason)

            items.append(
                RefactorVerificationItem(
                    file=rel_path,
                    function_name=fn_name,
                    classification=cls,
                    verdict=verdict,
                    uncertainty=tuple(uncertainty),
                )
            )
    return items
