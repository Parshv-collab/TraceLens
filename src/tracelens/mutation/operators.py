"""AST mutation operators, site verification, and semantic equivalence filtering."""

from __future__ import annotations

import ast
import functools
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import DomainAssumption, MutantStatus, MutationResult, MutationSite, VerdictStatus
from tracelens.security import sha256_json, sha256_text

OP_SWAP: dict[type[ast.AST], type[ast.AST]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.Div,
    ast.Div: ast.Mult,
    ast.FloorDiv: ast.Div,
    ast.Mod: ast.Mult,
    ast.Pow: ast.Mult,
    ast.And: ast.Or,
    ast.Or: ast.And,
    ast.BitAnd: ast.BitOr,
    ast.BitOr: ast.BitAnd,
    ast.BitXor: ast.BitAnd,
    ast.LShift: ast.RShift,
    ast.RShift: ast.LShift,
}

_STMT_SWAP_SCALE = 100000
_STMT_LIST_FIELDS: tuple[str, ...] = ("body", "orelse", "finalbody")
_SIMPLE_SWAPPABLE_STMTS: tuple[type[ast.AST], ...] = (
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.Expr,
    ast.Delete,
    ast.Assert,
)
_DOC_CONTAINERS: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.ClassDef,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
)
_STMT_CONTAINERS: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.ClassDef,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.ExceptHandler,
)
if hasattr(ast, "TryStar"):
    _STMT_CONTAINERS = _STMT_CONTAINERS + (ast.TryStar,)
if hasattr(ast, "match_case"):
    _STMT_CONTAINERS = _STMT_CONTAINERS + (ast.match_case,)

_MUTATED_STR_SENTINEL = "__tracelens_mut__"


@dataclass(frozen=True)
class SiteRecord:
    """Rich metadata for a mutation site including column offset and preview segment."""

    site: MutationSite
    lineno: int
    col_offset: int
    kind: str
    orig_src: str
    mut_src: str


def _normalized_segment(src: str, node: ast.AST) -> str:
    return " ".join((ast.get_source_segment(src, node) or ast.unparse(node)).split())


def _extract_simple_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
        and not isinstance(node.operand.value, bool)
    ):
        return -node.operand.value
    return None


def _make_int_expr(value: int) -> ast.expr:
    if value < 0:
        return ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=-value))
    return ast.Constant(value=value)


def _skip_ids(tree: ast.AST) -> set[int]:
    skip: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.If) and ast.unparse(n.test) in (
            "__name__ == '__main__'",
            "'__main__' == __name__",
        ):
            skip.update(id(x) for x in ast.walk(n))
        if isinstance(n, _DOC_CONTAINERS) and ast.get_docstring(n, clean=False) is not None:
            skip.update(id(x) for x in ast.walk(n.body[0]))
        if isinstance(n, ast.FormattedValue) and n.format_spec is not None:
            skip.update(id(x) for x in ast.walk(n.format_spec))
        if isinstance(n, ast.Slice):
            # Slice bounds are handled directly by slice_* operators without duplicating int/unary_op.
            for bound in (n.lower, n.upper, n.step):
                if bound is not None and _extract_simple_int(bound) is not None:
                    skip.update(id(x) for x in ast.walk(bound))
        for attr in ("annotation", "returns"):
            if (sub := getattr(n, attr, None)) is not None:
                skip.update(id(x) for x in ast.walk(sub))
    return skip


def _replace_node(root: ast.AST, target: ast.AST, replacement: ast.AST) -> ast.AST:
    ast.copy_location(replacement, target)
    for parent in ast.walk(root):
        for field, val in ast.iter_fields(parent):
            if val is target:
                setattr(parent, field, replacement)
                return replacement
            if isinstance(val, list):
                for idx, item in enumerate(val):
                    if item is target:
                        val[idx] = replacement
                        return replacement
    return replacement


def _is_swappable_stmt(stmt: ast.stmt, is_first_doc_stmt: bool) -> bool:
    if not isinstance(stmt, _SIMPLE_SWAPPABLE_STMTS):
        return False
    if is_first_doc_stmt and isinstance(stmt, ast.Expr):
        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            return False
    return True


def _site_specs(n: ast.AST, skip: set[int]) -> list[tuple[str, int | None]]:
    specs: list[tuple[str, int | None]] = []

    if isinstance(n, ast.Compare):
        specs.extend(("cmp", i) for i, op in enumerate(n.ops) if type(op) in OP_SWAP)
        return specs

    if isinstance(n, (ast.BinOp, ast.BoolOp)) and type(n.op) in OP_SWAP:
        return [("op", None)]

    if isinstance(n, ast.UnaryOp):
        if isinstance(n.op, ast.Not):
            return [("del_not", None)]
        if isinstance(n.op, (ast.USub, ast.UAdd, ast.Invert)):
            return [("unary_op", None)]
        return []

    if isinstance(n, ast.If):
        if not (isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not)):
            specs.append(("neg_test", None))
        if not (isinstance(n.test, ast.Constant) and isinstance(n.test.value, bool)):
            specs.append(("branch_true", None))
            specs.append(("branch_false", None))
        return specs

    if isinstance(n, (ast.While, ast.IfExp, ast.Assert)):
        if not (isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not)):
            return [("neg_test", None)]
        return []

    if isinstance(n, ast.Break):
        return [("break_continue", None)]

    if isinstance(n, ast.Continue):
        return [("break_continue", None)]

    if isinstance(n, ast.Slice):
        if n.step is not None:
            specs.append(("slice_del_step", None))
        if _extract_simple_int(n.lower) is not None:
            specs.append(("slice_lower_inc", None))
            specs.append(("slice_lower_dec", None))
        if _extract_simple_int(n.upper) is not None:
            specs.append(("slice_upper_inc", None))
            specs.append(("slice_upper_dec", None))
        return specs

    if isinstance(n, ast.Constant):
        if isinstance(n.value, bool):
            return [("bool", None)]
        if isinstance(n.value, int):
            specs.append(("int", None))
            if -1000 <= n.value <= 1000:
                specs.append(("int_dec", None))
            return specs
        if isinstance(n.value, str):
            return [("str", None)]
        return []

    if isinstance(n, ast.List) and isinstance(n.ctx, ast.Load) and len(n.elts) > 0:
        return [("col_empty", None)]
    if isinstance(n, ast.Tuple) and isinstance(n.ctx, ast.Load) and len(n.elts) > 0:
        return [("col_empty", None)]
    if isinstance(n, ast.Dict) and len(n.keys) > 0:
        return [("col_empty", None)]
    if isinstance(n, ast.Set) and len(n.elts) > 0:
        return [("col_empty", None)]

    if isinstance(n, ast.Return) and n.value is not None:
        if not (isinstance(n.value, ast.Constant) and n.value.value is None):
            return [("ret_none", None)]
        return []

    if isinstance(n, (ast.AugAssign, ast.Assign)) or (
        isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
    ):
        extra = [("op", None)] if isinstance(n, ast.AugAssign) and type(n.op) in OP_SWAP else []
        return extra + [("del_stmt", None)]

    if isinstance(n, _STMT_CONTAINERS):
        is_doc_parent = isinstance(n, _DOC_CONTAINERS)
        for field_idx, field_name in enumerate(_STMT_LIST_FIELDS):
            stmts = getattr(n, field_name, None)
            if not isinstance(stmts, list) or len(stmts) < 2:
                continue
            for stmt_idx in range(len(stmts) - 1):
                s1, s2 = stmts[stmt_idx], stmts[stmt_idx + 1]
                if id(s1) in skip or id(s2) in skip:
                    continue
                if not _is_swappable_stmt(s1, is_doc_parent and field_name == "body" and stmt_idx == 0):
                    continue
                if not _is_swappable_stmt(s2, False):
                    continue
                if ast.dump(s1) == ast.dump(s2):
                    continue
                specs.append(("stmt_swap", field_idx * _STMT_SWAP_SCALE + stmt_idx))
        return specs

    return []


def _site_target_info(src: str, node: ast.AST, kind: str, arg: int | None) -> tuple[int, int, int, str] | None:
    """Return (lineno, end_lineno, col_offset, orig_src) for a site or None if incompatible."""
    if kind in ("neg_test", "branch_true", "branch_false"):
        if not hasattr(node, "test"):
            return None
        t = node.test  # type: ignore[attr-defined]
        ln = getattr(t, "lineno", getattr(node, "lineno", 0))
        end_ln = getattr(t, "end_lineno", ln) or ln
        col = getattr(t, "col_offset", 0)
        return ln, end_ln, col, _normalized_segment(src, t)

    if kind == "stmt_swap":
        if arg is None or not isinstance(node, _STMT_CONTAINERS):
            return None
        field_idx, stmt_idx = divmod(arg, _STMT_SWAP_SCALE)
        if field_idx >= len(_STMT_LIST_FIELDS):
            return None
        stmts = getattr(node, _STMT_LIST_FIELDS[field_idx], None)
        if not isinstance(stmts, list) or stmt_idx < 0 or stmt_idx + 1 >= len(stmts):
            return None
        s1, s2 = stmts[stmt_idx], stmts[stmt_idx + 1]
        ln = getattr(s1, "lineno", 0)
        end_ln = getattr(s2, "end_lineno", getattr(s2, "lineno", ln)) or ln
        col = getattr(s1, "col_offset", 0)
        orig = " ".join(f"{_normalized_segment(src, s1)}; {_normalized_segment(src, s2)}".split())
        return ln, end_ln, col, orig

    ln = getattr(node, "lineno", None)
    if ln is None:
        return None
    end_ln = getattr(node, "end_lineno", ln) or ln
    col = getattr(node, "col_offset", 0)
    return ln, end_ln, col, _normalized_segment(src, node)


def _node_matches_kind(node: ast.AST, kind: str, arg: int | None) -> bool:
    if kind == "cmp":
        return (
            isinstance(node, ast.Compare)
            and arg is not None
            and 0 <= arg < len(node.ops)
            and type(node.ops[arg]) in OP_SWAP
        )
    if kind == "op":
        return isinstance(node, (ast.BinOp, ast.BoolOp, ast.AugAssign)) and type(node.op) in OP_SWAP
    if kind == "del_not":
        return isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)
    if kind == "unary_op":
        return isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd, ast.Invert))
    if kind == "neg_test":
        return isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert))
    if kind in ("branch_true", "branch_false"):
        return isinstance(node, ast.If)
    if kind == "break_continue":
        return isinstance(node, (ast.Break, ast.Continue))
    if kind == "slice_del_step":
        return isinstance(node, ast.Slice) and node.step is not None
    if kind in ("slice_lower_inc", "slice_lower_dec"):
        return isinstance(node, ast.Slice) and _extract_simple_int(node.lower) is not None
    if kind in ("slice_upper_inc", "slice_upper_dec"):
        return isinstance(node, ast.Slice) and _extract_simple_int(node.upper) is not None
    if kind == "bool":
        return isinstance(node, ast.Constant) and isinstance(node.value, bool)
    if kind in ("int", "int_dec"):
        return isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool)
    if kind == "str":
        return isinstance(node, ast.Constant) and isinstance(node.value, str)
    if kind == "col_empty":
        return isinstance(node, (ast.List, ast.Tuple, ast.Dict, ast.Set))
    if kind == "ret_none":
        return isinstance(node, ast.Return) and node.value is not None
    if kind == "del_stmt":
        return isinstance(node, (ast.Assign, ast.AugAssign, ast.Expr))
    if kind == "stmt_swap":
        return isinstance(node, _STMT_CONTAINERS) and arg is not None
    return False


_EQ_CACHE_LOCK = threading.Lock()
_EQ_CACHE: OrderedDict[tuple[str, str, str, str, str], Any] = OrderedDict()
_EQ_CACHE_MAX = 2048


@functools.lru_cache(maxsize=256)
def _extract_orig_function_spans(orig_src: str) -> tuple[tuple[str, int, int, str], ...]:
    """Parse and unparse all FunctionDef nodes in orig_src once per source string."""
    try:
        tree = ast.parse(orig_src)
    except SyntaxError:
        return ()
    spans: list[tuple[str, int, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            spans.append((node.name, node.lineno, end, ast.unparse(node)))
    return tuple(spans)


def _find_enclosing_function_sources(orig_src: str, mut_src: str, lineno: int) -> tuple[str, str, str] | None:
    """Return (func_name, orig_func_src, mut_func_src) for the innermost function enclosing lineno."""
    spans = _extract_orig_function_spans(orig_src)
    if not spans:
        return None
    best: tuple[str, int, int, str] | None = None
    for name, start, end, unparsed in spans:
        if start <= lineno <= end:
            if best is None or start >= best[1]:
                best = (name, start, end, unparsed)
    if best is None:
        return None
    try:
        mut_tree = ast.parse(mut_src)
    except SyntaxError:
        return None

    # Match the corresponding FunctionDef in mut_tree by name and closest start lineno.
    mut_matches = [
        n
        for n in ast.walk(mut_tree)
        if isinstance(n, ast.FunctionDef) and n.name == best[0]
    ]
    if not mut_matches:
        return None
    mut_fn = min(mut_matches, key=lambda n: abs(n.lineno - best[1]))
    return best[0], best[3], ast.unparse(mut_fn)


def check_mutant_equivalence(
    src: str,
    site: MutationSite,
    assumptions: Any = None,
) -> Any:
    """Lazily invoke Dept B semantic comparison to check if a mutant is provably equivalent.

    ONLY returns a verdict from Dept B's public ``compare_functions`` /
    ``compare_expressions``; never guesses equivalence without proof.
    """
    mut_res = make_mutant(src, site)
    if mut_res is None:
        return None
    mut_src, _mut_seg, expr_old, expr_new = mut_res

    try:
        from tracelens.semantic.engine import compare_expressions
        from tracelens.semantic.function_lift import compare_functions
    except Exception:
        return None

    enc = _find_enclosing_function_sources(src, mut_src, site.lineno)
    can_cache = (
        (assumptions is None or isinstance(assumptions, DomainAssumption))
        and getattr(compare_expressions, "__module__", "") == "tracelens.semantic.engine"
        and getattr(compare_functions, "__module__", "") == "tracelens.semantic.function_lift"
    )
    cache_key: tuple[str, str, str, str, str] | None = None
    if can_cache:
        dom_obj = assumptions if isinstance(assumptions, DomainAssumption) else DomainAssumption()
        cache_key = (
            sha256_text(enc[1] if enc is not None else ""),
            sha256_text(enc[2] if enc is not None else ""),
            sha256_text(expr_old or ""),
            sha256_text(expr_new or ""),
            sha256_json(dom_obj.to_dict()),
        )
        with _EQ_CACHE_LOCK:
            if cache_key in _EQ_CACHE:
                _EQ_CACHE.move_to_end(cache_key)
                return _EQ_CACHE[cache_key]

    def _compute() -> Any:
        fn_verdict = None
        if enc is not None:
            _fn_name, orig_fn_src, mut_fn_src = enc
            try:
                fn_verdict = compare_functions(orig_fn_src, mut_fn_src, assumptions=assumptions)
                if fn_verdict.status in (VerdictStatus.EQUIVALENT, VerdictStatus.DIFFERENT):
                    return fn_verdict
            except Exception:
                fn_verdict = None

        if expr_old and expr_new:
            try:
                expr_verdict = compare_expressions(expr_old, expr_new, assumptions=assumptions)
                if expr_verdict.status in (VerdictStatus.EQUIVALENT, VerdictStatus.DIFFERENT):
                    return expr_verdict
                if fn_verdict is None or fn_verdict.status == VerdictStatus.UNSUPPORTED:
                    return expr_verdict
            except Exception:
                pass

        return fn_verdict

    verdict = _compute()
    if cache_key is not None and verdict is not None:
        with _EQ_CACHE_LOCK:
            _EQ_CACHE[cache_key] = verdict
            _EQ_CACHE.move_to_end(cache_key)
            if len(_EQ_CACHE) > _EQ_CACHE_MAX:
                _EQ_CACHE.popitem(last=False)
    return verdict


def filter_equivalent_mutants(
    src: str,
    sites: list[MutationSite],
    *,
    semantic_check: bool = True,
    assumptions: Any = None,
) -> tuple[list[MutationSite], list[MutationResult]]:
    """Separate provably equivalent mutants using Dept B without guessing.

    Returns ``(remaining_sites, equivalent_results)``.
    """
    if not semantic_check:
        return list(sites), []

    remaining: list[MutationSite] = []
    equivalent: list[MutationResult] = []
    for site in sites:
        verdict = check_mutant_equivalence(src, site, assumptions=assumptions)
        if verdict is not None and verdict.status == VerdictStatus.EQUIVALENT:
            mut_res = make_mutant(src, site)
            mut_seg = mut_res[1] if mut_res is not None else ""
            equivalent.append(
                MutationResult(
                    site=site,
                    mut_src_segment=mut_seg,
                    status=MutantStatus.EQUIVALENT,
                    attributed_tests=(),
                    detail=f"Proven equivalent by {verdict.solver_backend}",
                    semantic_verdict=verdict,
                    explanation=(
                        f"Mutant at {site.file}:{site.lineno} ({site.kind}: {site.orig_src!r} -> {mut_seg!r}) "
                        f"was proven semantically equivalent: {verdict.reason}"
                    ),
                    equivalent_reason=verdict.reason,
                    duration_ms=0.0,
                )
            )
        else:
            remaining.append(site)
    return remaining, equivalent


def find_sites(
    src: str,
    lines: set[int] | None = None,
    rel_path: str = "<unknown>",
    *,
    semantic_check: bool = False,
    filter_equivalent: bool = False,
    assumptions: Any = None,
) -> list[MutationSite]:
    """Return list of MutationSite objects for mutable AST sites."""
    tree = ast.parse(src, rel_path)
    skip = _skip_ids(tree)
    off = {i + 1 for i, x in enumerate(src.split("\n")) if "# pragma: no mutate" in x}
    out: list[MutationSite] = []

    for idx, node in enumerate(ast.walk(tree)):
        if id(node) in skip:
            continue
        if getattr(node, "lineno", None) is None and not isinstance(node, ast.Module):
            continue
        for kind, arg in _site_specs(node, skip):
            info = _site_target_info(src, node, kind, arg)
            if info is None:
                continue
            t_start, t_end, _col, orig = info
            span_lines = range(t_start, t_end + 1)
            # Honor '# pragma: no mutate' on any line of a multiline node span.
            if any(ln in off for ln in span_lines):
                continue
            if lines is None or any(ln in lines for ln in span_lines):
                out.append(
                    MutationSite(
                        file=rel_path,
                        idx=idx,
                        kind=kind,
                        arg=arg,
                        lineno=t_start,
                        end_lineno=t_end,
                        orig_src=orig,
                    )
                )
    if semantic_check or filter_equivalent:
        out, _ = filter_equivalent_mutants(src, out, semantic_check=True, assumptions=assumptions)
    return out


def get_site_metadata(src: str, site: MutationSite) -> dict[str, Any] | None:
    """Return unambiguous verified metadata (lineno, col_offset, kind, orig_src, mut_src) for site."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    nodes = list(ast.walk(tree))
    if not (0 <= site.idx < len(nodes)):
        return None
    node = nodes[site.idx]
    if not _node_matches_kind(node, site.kind, site.arg):
        return None
    info = _site_target_info(src, node, site.kind, site.arg)
    if info is None:
        return None
    ln, end_ln, col, orig = info
    if site.lineno > 0 and ln != site.lineno:
        return None
    if site.end_lineno > 0 and end_ln != site.end_lineno:
        return None
    if site.orig_src and orig != site.orig_src:
        return None
    mut_res = make_mutant(src, site)
    if mut_res is None:
        return None
    return {
        "lineno": ln,
        "end_lineno": end_ln,
        "col_offset": col,
        "kind": site.kind,
        "orig_src": orig,
        "mut_src": mut_res[1],
    }


def find_site_records(
    src: str,
    lines: set[int] | None = None,
    rel_path: str = "<unknown>",
) -> list[SiteRecord]:
    """Return rich SiteRecord entries recording lineno, col_offset, kind, orig_src, and mut_src."""
    sites = find_sites(src, lines=lines, rel_path=rel_path)
    records: list[SiteRecord] = []
    for site in sites:
        meta = get_site_metadata(src, site)
        if meta is None:
            continue
        records.append(
            SiteRecord(
                site=site,
                lineno=meta["lineno"],
                col_offset=meta["col_offset"],
                kind=meta["kind"],
                orig_src=meta["orig_src"],
                mut_src=meta["mut_src"],
            )
        )
    return records


def make_mutant(src: str, site: MutationSite) -> tuple[str, str, str | None, str | None] | None:
    """Apply site to a fresh AST after verifying the target site unambiguously.

    Returns ``(mutated_src, mut_seg, expr_old, expr_new)`` or ``None``.
    """
    tree = ast.parse(src)
    nodes = list(ast.walk(tree))
    if not (0 <= site.idx < len(nodes)):
        return None
    node = nodes[site.idx]
    if not _node_matches_kind(node, site.kind, site.arg):
        return None
    info = _site_target_info(src, node, site.kind, site.arg)
    if info is None:
        return None
    ln, end_ln, _col, orig = info
    if site.lineno > 0 and ln != site.lineno:
        return None
    if site.end_lineno > 0 and end_ln != site.end_lineno:
        return None
    if site.orig_src and orig != site.orig_src:
        return None

    expr_old: str | None = None
    expr_new: str | None = None
    mut_seg: str = ""

    if site.kind == "cmp":
        expr_old = ast.unparse(node)
        node.ops[site.arg] = OP_SWAP[type(node.ops[site.arg])]()  # type: ignore[attr-defined,index]
        expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "op":
        if isinstance(node, (ast.BinOp, ast.BoolOp)):
            expr_old = ast.unparse(node)
        node.op = OP_SWAP[type(node.op)]()  # type: ignore[attr-defined]
        if isinstance(node, (ast.BinOp, ast.BoolOp)):
            expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "del_not":
        expr_old = ast.unparse(node)
        node = _replace_node(tree, node, node.operand)  # type: ignore[attr-defined]
        expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "unary_op":
        expr_old = ast.unparse(node)
        if isinstance(node.op, ast.USub):  # type: ignore[attr-defined]
            node.op = ast.UAdd()  # type: ignore[attr-defined]
        elif isinstance(node.op, ast.UAdd):  # type: ignore[attr-defined]
            node.op = ast.USub()  # type: ignore[attr-defined]
        elif isinstance(node.op, ast.Invert):  # type: ignore[attr-defined]
            node = _replace_node(tree, node, node.operand)  # type: ignore[attr-defined]
        expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "neg_test":
        expr_old = ast.unparse(node.test)  # type: ignore[attr-defined]
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)  # type: ignore[attr-defined]
        node = node.test  # type: ignore[attr-defined]
        expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind in ("branch_true", "branch_false"):
        expr_old = ast.unparse(node.test)  # type: ignore[attr-defined]
        val = site.kind == "branch_true"
        node.test = ast.Constant(value=val)  # type: ignore[attr-defined]
        expr_new = ast.unparse(node.test)  # type: ignore[attr-defined]
        mut_seg = expr_new
    elif site.kind == "break_continue":
        repl: ast.stmt = ast.Continue() if isinstance(node, ast.Break) else ast.Break()
        node = _replace_node(tree, node, repl)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "slice_del_step":
        node.step = None  # type: ignore[attr-defined]
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind in ("slice_lower_inc", "slice_lower_dec"):
        cur = _extract_simple_int(node.lower)  # type: ignore[attr-defined]
        if cur is None:
            return None
        delta = 1 if site.kind == "slice_lower_inc" else -1
        node.lower = _make_int_expr(cur + delta)  # type: ignore[attr-defined]
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind in ("slice_upper_inc", "slice_upper_dec"):
        cur = _extract_simple_int(node.upper)  # type: ignore[attr-defined]
        if cur is None:
            return None
        delta = 1 if site.kind == "slice_upper_inc" else -1
        node.upper = _make_int_expr(cur + delta)  # type: ignore[attr-defined]
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind in ("bool", "int", "int_dec"):
        expr_old = ast.unparse(node)
        v = node.value  # type: ignore[attr-defined]
        if site.kind == "bool":
            node.value = not v  # type: ignore[attr-defined]
        elif site.kind == "int":
            node.value = (1 - v) if v in (0, 1) else v + 1  # type: ignore[attr-defined]
        else:
            node.value = (v + 1) if v == 1 else v - 1  # type: ignore[attr-defined]
        expr_new = ast.unparse(node)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "str":
        v = node.value  # type: ignore[attr-defined]
        node.value = _MUTATED_STR_SENTINEL if v == "" else ""  # type: ignore[attr-defined]
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "col_empty":
        if isinstance(node, ast.List):
            repl_expr: ast.expr = ast.List(elts=[], ctx=ast.Load())
        elif isinstance(node, ast.Tuple):
            repl_expr = ast.Tuple(elts=[], ctx=ast.Load())
        elif isinstance(node, ast.Dict):
            repl_expr = ast.Dict(keys=[], values=[])
        elif isinstance(node, ast.Set):
            repl_expr = ast.Call(func=ast.Name(id="set", ctx=ast.Load()), args=[], keywords=[])
        else:
            return None
        node = _replace_node(tree, node, repl_expr)
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "ret_none":
        node.value = ast.Constant(value=None)  # type: ignore[attr-defined]
        mut_seg = " ".join(ast.unparse(node).split())
    elif site.kind == "stmt_swap":
        assert site.arg is not None
        field_idx, stmt_idx = divmod(site.arg, _STMT_SWAP_SCALE)
        stmts = getattr(node, _STMT_LIST_FIELDS[field_idx])
        stmts[stmt_idx], stmts[stmt_idx + 1] = stmts[stmt_idx + 1], stmts[stmt_idx]
        mut_seg = " ".join(f"{ast.unparse(stmts[stmt_idx])}; {ast.unparse(stmts[stmt_idx + 1])}".split())
    else:
        node = _replace_node(tree, node, ast.Pass())
        mut_seg = " ".join(ast.unparse(node).split())

    try:
        ast.fix_missing_locations(tree)
        mut_src = ast.unparse(tree)
        compile(mut_src, "<mutant>", "exec")
    except (SyntaxError, ValueError):
        return None
    return mut_src, mut_seg, expr_old, expr_new
