"""Structural AST change detection beyond positional matching (Department A)."""

from __future__ import annotations

import ast
import copy
import hashlib
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AstNodeEdit:
    """One structural AST edit between two versions of a symbol."""

    edit_kind: str  # added|removed|renamed|moved|signature_changed|body_modified
    symbol_old: str | None
    symbol_new: str | None
    file_old: str | None
    file_new: str | None
    lineno_old: int | None
    lineno_new: int | None
    similarity: float
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "edit_kind": self.edit_kind,
            "symbol_old": self.symbol_old,
            "symbol_new": self.symbol_new,
            "file_old": self.file_old,
            "file_new": self.file_new,
            "lineno_old": self.lineno_old,
            "lineno_new": self.lineno_new,
            "similarity": self.similarity,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AstFileDiff:
    """Structural AST diff for a single Python source file."""

    rel_path: str
    edits: tuple[AstNodeEdit, ...]
    unchanged_symbols: tuple[str, ...]
    syntax_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "edits": [e.to_dict() for e in self.edits],
            "unchanged_symbols": list(self.unchanged_symbols),
            "syntax_error": self.syntax_error,
        }


@dataclass(frozen=True)
class _SymbolRep:
    qualname: str
    bare_name: str
    scope: str
    kind: str  # function | async_function | class
    lineno: int
    end_lineno: int
    order_idx: int
    exact_dump: str
    body_struct_hash: str
    param_signature: str
    param_arity: tuple[int, int, bool, int, bool]
    tokens: Counter[str]


class _AlphaNormalizer(ast.NodeTransformer):
    """Normalize parameter names and self-recursion for structural subtree hashing."""

    def __init__(self, sym_name: str, param_map: dict[str, str]) -> None:
        self.sym_name = sym_name
        self.param_map = param_map

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if node.id in self.param_map:
            node.id = self.param_map[node.id]
        elif node.id == self.sym_name:
            node.id = "_SELF_"
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:
        if node.arg in self.param_map:
            node.arg = self.param_map[node.arg]
        return self.generic_visit(node)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _safe_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ast.dump(node, include_attributes=False)


def _collect_tokens(nodes: list[ast.AST]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for root in nodes:
        for n in ast.walk(root):
            counts[f"N:{type(n).__name__}"] += 1
            if isinstance(n, ast.Name):
                counts[f"I:{n.id}"] += 1
            elif isinstance(n, ast.Attribute):
                counts[f"A:{n.attr}"] += 1
            elif isinstance(n, ast.Constant):
                counts[f"C:{type(n.value).__name__}:{repr(n.value)[:32]}"] += 1
            elif isinstance(n, ast.arg):
                counts[f"P:{n.arg}"] += 1
    return counts


def _multiset_jaccard(c1: Counter[str], c2: Counter[str]) -> float:
    if not c1 and not c2:
        return 1.0
    if not c1 or not c2:
        return 0.0
    keys = set(c1.keys()) | set(c2.keys())
    inter = sum(min(c1[k], c2[k]) for k in keys)
    union = sum(max(c1[k], c2[k]) for k in keys)
    return inter / union if union else 0.0


def _fn_param_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, tuple[int, int, bool, int, bool], dict[str, str]]:
    args = node.args
    posonly = [a.arg for a in args.posonlyargs]
    regular = [a.arg for a in args.args]
    kwonly = [a.arg for a in args.kwonlyargs]
    vararg = args.vararg.arg if args.vararg else None
    kwarg = args.kwarg.arg if args.kwarg else None

    ordered_names = posonly + regular + ([vararg] if vararg else []) + kwonly + ([kwarg] if kwarg else [])
    param_map = {name: f"_p{i}" for i, name in enumerate(ordered_names)}

    pos_parts = [f"{a.arg}:{_safe_unparse(a.annotation)}" for a in args.posonlyargs]
    reg_parts = [f"{a.arg}:{_safe_unparse(a.annotation)}" for a in args.args]
    kw_parts = [f"{a.arg}:{_safe_unparse(a.annotation)}={_safe_unparse(d)}" for a, d in zip(args.kwonlyargs, args.kw_defaults)]
    defs = [_safe_unparse(d) for d in args.defaults]
    decs = [_safe_unparse(d) for d in node.decorator_list]
    ret = _safe_unparse(node.returns)
    v_str = f"*{vararg}:{_safe_unparse(args.vararg.annotation)}" if args.vararg else ""
    k_str = f"**{kwarg}:{_safe_unparse(args.kwarg.annotation)}" if args.kwarg else ""
    prefix = "async" if isinstance(node, ast.AsyncFunctionDef) else "def"

    sig = (
        f"{prefix}|decs={decs}|pos={pos_parts}|args={reg_parts}|defs={defs}"
        f"|var={v_str}|kw={kw_parts}|kwarg={k_str}|ret={ret}"
    )
    arity = (len(posonly), len(regular), vararg is not None, len(kwonly), kwarg is not None)
    return sig, arity, param_map


def _build_fn_rep(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    qualname: str,
    scope: str,
    order_idx: int,
) -> _SymbolRep:
    sig, arity, param_map = _fn_param_signature(node)
    exact_node = copy.deepcopy(node)
    exact_node.name = "__SYM__"
    exact_dump = f"{sig}|body={ast.dump(ast.Module(body=exact_node.body, type_ignores=[]), include_attributes=False)}"

    norm_body_mod = ast.Module(body=copy.deepcopy(node.body), type_ignores=[])
    norm_body_mod = _AlphaNormalizer(node.name, param_map).visit(norm_body_mod)
    body_struct_hash = _sha256(ast.dump(norm_body_mod, include_attributes=False))

    tokens = _collect_tokens(node.body)
    for dec in node.decorator_list:
        tokens.update(_collect_tokens([dec]))
    if node.returns is not None:
        tokens.update(_collect_tokens([node.returns]))
    tokens[f"ARITY:{arity}"] += 2

    return _SymbolRep(
        qualname=qualname,
        bare_name=node.name,
        scope=scope,
        kind="async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
        lineno=node.lineno,
        end_lineno=getattr(node, "end_lineno", node.lineno) or node.lineno,
        order_idx=order_idx,
        exact_dump=exact_dump,
        body_struct_hash=body_struct_hash,
        param_signature=sig,
        param_arity=arity,
        tokens=tokens,
    )


def _build_class_rep(node: ast.ClassDef, qualname: str, scope: str, order_idx: int) -> _SymbolRep:
    bases = [_safe_unparse(b) for b in node.bases]
    kws = [f"{kw.arg}={_safe_unparse(kw.value)}" for kw in node.keywords]
    decs = [_safe_unparse(d) for d in node.decorator_list]
    sig = f"class|decs={decs}|bases={bases}|kws={kws}"

    non_method_stmts: list[ast.stmt] = []
    method_names: list[str] = []
    for stmt in node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            method_names.append(stmt.name)
        else:
            non_method_stmts.append(stmt)

    exact_dump = (
        f"{sig}|members={method_names}|body="
        f"{ast.dump(ast.Module(body=non_method_stmts, type_ignores=[]), include_attributes=False)}"
    )
    norm_mod = ast.Module(body=copy.deepcopy(non_method_stmts), type_ignores=[])
    norm_mod = _AlphaNormalizer(node.name, {}).visit(norm_mod)
    body_struct_hash = _sha256(f"members={sorted(method_names)}|{ast.dump(norm_mod, include_attributes=False)}")

    tokens = _collect_tokens(non_method_stmts)
    for m in method_names:
        tokens[f"MEMBER:{m}"] += 2
    for b in bases:
        tokens[f"BASE:{b}"] += 2

    return _SymbolRep(
        qualname=qualname,
        bare_name=node.name,
        scope=scope,
        kind="class",
        lineno=node.lineno,
        end_lineno=getattr(node, "end_lineno", node.lineno) or node.lineno,
        order_idx=order_idx,
        exact_dump=exact_dump,
        body_struct_hash=body_struct_hash,
        param_signature=sig,
        param_arity=(len(bases), len(kws), False, 0, False),
        tokens=tokens,
    )


def _extract_symbol_reps(tree: ast.Module) -> dict[str, _SymbolRep]:
    reps: dict[str, _SymbolRep] = {}
    counter = 0

    def _walk(stmts: list[ast.stmt], scope: str) -> None:
        nonlocal counter
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qn = f"{scope}.{stmt.name}" if scope else stmt.name
                reps[qn] = _build_fn_rep(stmt, qn, scope, counter)
                counter += 1
            elif isinstance(stmt, ast.ClassDef):
                qn = f"{scope}.{stmt.name}" if scope else stmt.name
                reps[qn] = _build_class_rep(stmt, qn, scope, counter)
                counter += 1
                _walk(stmt.body, qn)

    _walk(tree.body, "")
    return reps


def _pair_similarity(old_rep: _SymbolRep, new_rep: _SymbolRep) -> float:
    old_is_cls = old_rep.kind == "class"
    new_is_cls = new_rep.kind == "class"
    if old_is_cls != new_is_cls:
        return 0.0

    if old_rep.body_struct_hash == new_rep.body_struct_hash:
        if old_rep.param_arity == new_rep.param_arity:
            return 1.0
        return 0.92

    jacc = _multiset_jaccard(old_rep.tokens, new_rep.tokens)
    bonus = 0.0
    if old_rep.bare_name == new_rep.bare_name:
        bonus += 0.15
    if old_rep.param_signature == new_rep.param_signature:
        bonus += 0.10
    elif old_rep.param_arity == new_rep.param_arity:
        bonus += 0.05
    return min(0.99, jacc + bonus)


def _lis_indices(seq: list[int]) -> set[int]:
    """Return positions in `seq` belonging to a Longest Increasing Subsequence."""
    if not seq:
        return set()
    tails: list[int] = []
    tail_pos: list[int] = []
    prev = [-1] * len(seq)
    for i, val in enumerate(seq):
        idx = bisect_left(tails, val)
        if idx == len(tails):
            tails.append(val)
            tail_pos.append(i)
        else:
            tails[idx] = val
            tail_pos[idx] = i
        if idx > 0:
            prev[i] = tail_pos[idx - 1]

    res: set[int] = set()
    cur = tail_pos[-1]
    while cur != -1:
        res.add(cur)
        cur = prev[cur]
    return res


def diff_ast_sources(
    old_src: str,
    new_src: str,
    rel_path: str = "<unknown>",
) -> AstFileDiff:
    """Compare two Python source strings structurally beyond positional line matching."""
    try:
        old_tree = ast.parse(old_src, rel_path)
    except SyntaxError as exc:
        return AstFileDiff(
            rel_path=rel_path,
            edits=(),
            unchanged_symbols=(),
            syntax_error=f"old syntax error: {exc.msg} (line {exc.lineno})",
        )
    try:
        new_tree = ast.parse(new_src, rel_path)
    except SyntaxError as exc:
        return AstFileDiff(
            rel_path=rel_path,
            edits=(),
            unchanged_symbols=(),
            syntax_error=f"new syntax error: {exc.msg} (line {exc.lineno})",
        )

    old_reps = _extract_symbol_reps(old_tree)
    new_reps = _extract_symbol_reps(new_tree)

    edits: list[AstNodeEdit] = []
    unchanged: list[str] = []

    common_names = [qn for qn in new_reps if qn in old_reps]
    # Check relative order stability among identical-dump common symbols.
    exact_common = [
        qn for qn in common_names if old_reps[qn].exact_dump == new_reps[qn].exact_dump and (old_reps[qn].kind == "class") == (new_reps[qn].kind == "class")
    ]
    old_pos_seq = [old_reps[qn].order_idx for qn in exact_common]
    stable_positions = _lis_indices(old_pos_seq)

    for idx, qn in enumerate(exact_common):
        o = old_reps[qn]
        n = new_reps[qn]
        if idx in stable_positions:
            unchanged.append(qn)
        else:
            edits.append(
                AstNodeEdit(
                    edit_kind="moved",
                    symbol_old=qn,
                    symbol_new=qn,
                    file_old=rel_path,
                    file_new=rel_path,
                    lineno_old=o.lineno,
                    lineno_new=n.lineno,
                    similarity=1.0,
                    detail=f"reordered within {rel_path}: lines {o.lineno} -> {n.lineno}",
                )
            )

    for qn in common_names:
        o = old_reps[qn]
        n = new_reps[qn]
        if o.exact_dump == n.exact_dump and (o.kind == "class") == (n.kind == "class"):
            continue
        sim = round(_pair_similarity(o, n), 4)
        if o.param_signature != n.param_signature:
            kind = "signature_changed"
            body_same = o.body_struct_hash == n.body_struct_hash
            detail = f"signature changed ({'body unchanged' if body_same else 'signature & body changed'})"
        else:
            kind = "body_modified"
            detail = "body modified with identical signature"
        edits.append(
            AstNodeEdit(
                edit_kind=kind,
                symbol_old=qn,
                symbol_new=qn,
                file_old=rel_path,
                file_new=rel_path,
                lineno_old=o.lineno,
                lineno_new=n.lineno,
                similarity=sim,
                detail=detail,
            )
        )

    unmatched_old = [old_reps[qn] for qn in old_reps if qn not in new_reps]
    unmatched_new = [new_reps[qn] for qn in new_reps if qn not in old_reps]

    # Pair unmatched symbols by structural similarity (renames & scope moves).
    candidates: list[tuple[float, _SymbolRep, _SymbolRep]] = []
    for o in unmatched_old:
        for n in unmatched_new:
            sim = _pair_similarity(o, n)
            if sim >= 0.45:
                candidates.append((sim, o, n))
    candidates.sort(key=lambda item: (-item[0], item[1].lineno, item[2].lineno))

    paired_old: set[str] = set()
    paired_new: set[str] = set()
    for sim, o, n in candidates:
        if o.qualname in paired_old or n.qualname in paired_new:
            continue
        paired_old.add(o.qualname)
        paired_new.add(n.qualname)
        if o.bare_name == n.bare_name and o.scope != n.scope:
            ekind = "moved"
            detail = f"moved scope: {o.qualname} -> {n.qualname}"
        else:
            ekind = "renamed"
            detail = f"renamed: {o.qualname} -> {n.qualname}"
        edits.append(
            AstNodeEdit(
                edit_kind=ekind,
                symbol_old=o.qualname,
                symbol_new=n.qualname,
                file_old=rel_path,
                file_new=rel_path,
                lineno_old=o.lineno,
                lineno_new=n.lineno,
                similarity=round(sim, 4),
                detail=detail,
            )
        )

    for o in unmatched_old:
        if o.qualname in paired_old:
            continue
        edits.append(
            AstNodeEdit(
                edit_kind="removed",
                symbol_old=o.qualname,
                symbol_new=None,
                file_old=rel_path,
                file_new=None,
                lineno_old=o.lineno,
                lineno_new=None,
                similarity=0.0,
                detail=f"removed {o.kind} {o.qualname}",
            )
        )

    for n in unmatched_new:
        if n.qualname in paired_new:
            continue
        edits.append(
            AstNodeEdit(
                edit_kind="added",
                symbol_old=None,
                symbol_new=n.qualname,
                file_old=None,
                file_new=rel_path,
                lineno_old=None,
                lineno_new=n.lineno,
                similarity=0.0,
                detail=f"added {n.kind} {n.qualname}",
            )
        )

    edits.sort(key=lambda e: (e.lineno_new or 0, e.lineno_old or 0, e.edit_kind, e.symbol_new or e.symbol_old or ""))
    return AstFileDiff(
        rel_path=rel_path,
        edits=tuple(edits),
        unchanged_symbols=tuple(sorted(unchanged)),
    )


def _extract_file_reps_safe(src: str, rel_path: str) -> tuple[dict[str, _SymbolRep], str | None]:
    try:
        tree = ast.parse(src, rel_path)
    except SyntaxError as exc:
        return {}, f"syntax error: {exc.msg} (line {exc.lineno})"
    return _extract_symbol_reps(tree), None


def diff_source_trees(
    old_files: dict[str, str],
    new_files: dict[str, str],
) -> dict[str, Any]:
    """Compare old and new source trees, including cross-file symbol moves and renames."""
    all_paths = sorted(set(old_files.keys()) | set(new_files.keys()))
    file_diffs: dict[str, AstFileDiff] = {}

    old_reps_by_file: dict[str, dict[str, _SymbolRep]] = {}
    new_reps_by_file: dict[str, dict[str, _SymbolRep]] = {}

    for p in all_paths:
        if p in old_files and p in new_files:
            fd = diff_ast_sources(old_files[p], new_files[p], rel_path=p)
            file_diffs[p] = fd
            o_reps, _ = _extract_file_reps_safe(old_files[p], p)
            n_reps, _ = _extract_file_reps_safe(new_files[p], p)
            old_reps_by_file[p] = o_reps
            new_reps_by_file[p] = n_reps
        elif p in old_files:
            o_reps, err = _extract_file_reps_safe(old_files[p], p)
            old_reps_by_file[p] = o_reps
            edits = tuple(
                AstNodeEdit(
                    edit_kind="removed",
                    symbol_old=rep.qualname,
                    symbol_new=None,
                    file_old=p,
                    file_new=None,
                    lineno_old=rep.lineno,
                    lineno_new=None,
                    similarity=0.0,
                    detail=f"removed {rep.kind} {rep.qualname} (file removed)",
                )
                for rep in o_reps.values()
            )
            file_diffs[p] = AstFileDiff(rel_path=p, edits=edits, unchanged_symbols=(), syntax_error=err)
        else:
            n_reps, err = _extract_file_reps_safe(new_files[p], p)
            new_reps_by_file[p] = n_reps
            edits = tuple(
                AstNodeEdit(
                    edit_kind="added",
                    symbol_old=None,
                    symbol_new=rep.qualname,
                    file_old=None,
                    file_new=p,
                    lineno_old=None,
                    lineno_new=rep.lineno,
                    similarity=0.0,
                    detail=f"added {rep.kind} {rep.qualname} (file added)",
                )
                for rep in n_reps.values()
            )
            file_diffs[p] = AstFileDiff(rel_path=p, edits=edits, unchanged_symbols=(), syntax_error=err)

    # Collect unmatched removed & added edits across all files for cross-file move/rename detection.
    removed_pool: list[tuple[str, AstNodeEdit, _SymbolRep]] = []
    added_pool: list[tuple[str, AstNodeEdit, _SymbolRep]] = []

    for p, fd in file_diffs.items():
        for ed in fd.edits:
            if ed.edit_kind == "removed" and ed.symbol_old and ed.symbol_old in old_reps_by_file.get(p, {}):
                removed_pool.append((p, ed, old_reps_by_file[p][ed.symbol_old]))
            elif ed.edit_kind == "added" and ed.symbol_new and ed.symbol_new in new_reps_by_file.get(p, {}):
                added_pool.append((p, ed, new_reps_by_file[p][ed.symbol_new]))

    cross_candidates: list[tuple[float, int, int]] = []
    for i, (fp_o, _, rep_o) in enumerate(removed_pool):
        for j, (fp_n, _, rep_n) in enumerate(added_pool):
            if fp_o == fp_n:
                continue
            sim = _pair_similarity(rep_o, rep_n)
            if sim >= 0.55:
                cross_candidates.append((sim, i, j))
    cross_candidates.sort(key=lambda t: (-t[0], removed_pool[t[1]][0], added_pool[t[2]][0]))

    used_removed: set[int] = set()
    used_added: set[int] = set()
    cross_moves: list[AstNodeEdit] = []
    superseded_edits: set[tuple[str, str, str | None, str | None]] = set()

    for sim, i, j in cross_candidates:
        if i in used_removed or j in used_added:
            continue
        used_removed.add(i)
        used_added.add(j)
        fp_o, ed_o, rep_o = removed_pool[i]
        fp_n, ed_n, rep_n = added_pool[j]
        ekind = "moved" if rep_o.bare_name == rep_n.bare_name else "renamed"
        cross_moves.append(
            AstNodeEdit(
                edit_kind=ekind,
                symbol_old=rep_o.qualname,
                symbol_new=rep_n.qualname,
                file_old=fp_o,
                file_new=fp_n,
                lineno_old=rep_o.lineno,
                lineno_new=rep_n.lineno,
                similarity=round(sim, 4),
                detail=f"cross-file {ekind}: {fp_o}:{rep_o.qualname} -> {fp_n}:{rep_n.qualname}",
            )
        )
        superseded_edits.add((fp_o, "removed", ed_o.symbol_old, None))
        superseded_edits.add((fp_n, "added", None, ed_n.symbol_new))

    all_edits: list[AstNodeEdit] = list(cross_moves)
    for p, fd in file_diffs.items():
        for ed in fd.edits:
            key = (p, ed.edit_kind, ed.symbol_old, ed.symbol_new)
            if key not in superseded_edits:
                all_edits.append(ed)

    return {
        "file_diffs": {p: fd.to_dict() for p, fd in file_diffs.items()},
        "cross_file_moves": [m.to_dict() for m in cross_moves],
        "edits": [e.to_dict() for e in all_edits],
        "constant_edits": _collect_tree_constant_edits(old_files, new_files),
    }


def _extract_dict_keys(node: ast.expr) -> set[Any]:
    if not isinstance(node, ast.Dict):
        return set()
    out: set[Any] = set()
    for k in node.keys:
        if isinstance(k, ast.Constant) and isinstance(k.value, (str, int, bool)):
            out.add(k.value)
    return out


def _extract_attr_const_map(tree: ast.Module) -> dict[str, tuple[int, str, str, set[Any]]]:
    """Extract module constants (`TIMEOUT`), class attributes (`Cls.RATE`), and callable decorator signatures."""
    items: dict[str, tuple[int, str, str, set[Any]]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            val_s = _safe_unparse(stmt.value)
            dkeys = _extract_dict_keys(stmt.value)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    items[tgt.id] = (stmt.lineno, val_s, "constant", dkeys)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            items[stmt.target.id] = (stmt.lineno, _safe_unparse(stmt.value), "constant", _extract_dict_keys(stmt.value))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.decorator_list:
            decs = "|".join(_safe_unparse(d) for d in stmt.decorator_list)
            items[stmt.name] = (stmt.lineno, decs, "decorator", set())
        elif isinstance(stmt, ast.ClassDef):
            for cstmt in stmt.body:
                if isinstance(cstmt, ast.Assign):
                    val_s = _safe_unparse(cstmt.value)
                    dkeys = _extract_dict_keys(cstmt.value)
                    for tgt in cstmt.targets:
                        if isinstance(tgt, ast.Name):
                            items[f"{stmt.name}.{tgt.id}"] = (cstmt.lineno, val_s, "class_attr", dkeys)
                elif isinstance(cstmt, ast.AnnAssign) and isinstance(cstmt.target, ast.Name) and cstmt.value is not None:
                    items[f"{stmt.name}.{cstmt.target.id}"] = (cstmt.lineno, _safe_unparse(cstmt.value), "class_attr", _extract_dict_keys(cstmt.value))
                elif isinstance(cstmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and cstmt.decorator_list:
                    decs = "|".join(_safe_unparse(d) for d in cstmt.decorator_list)
                    items[f"{stmt.name}.{cstmt.name}"] = (cstmt.lineno, decs, "decorator", set())
    return items


def _changed_dict_literals(old_val: str, new_val: str, union_keys: set[Any]) -> list[Any]:
    if not union_keys:
        return []
    try:
        o_obj = ast.literal_eval(old_val)
        n_obj = ast.literal_eval(new_val)
        if isinstance(o_obj, dict) and isinstance(n_obj, dict):
            return sorted(
                (k for k in union_keys if o_obj.get(k) != n_obj.get(k) or (k in o_obj) != (k in n_obj)),
                key=repr,
            )[:8]
    except Exception:
        pass
    return sorted(union_keys, key=repr)[:4]


def diff_constant_and_decorator_changes(old_src: str, new_src: str, rel_path: str = "<unknown>") -> list[dict[str, Any]]:
    """Detect modified module constants, class-level attributes, and callable decorators between two snapshots."""
    try:
        o_tree = ast.parse(old_src, rel_path)
        n_tree = ast.parse(new_src, rel_path)
    except SyntaxError:
        return []
    o_map = _extract_attr_const_map(o_tree)
    n_map = _extract_attr_const_map(n_tree)
    out: list[dict[str, Any]] = []
    for sym in sorted(set(o_map) | set(n_map)):
        if sym in o_map and sym in n_map:
            o_ln, o_val, kind, o_keys = o_map[sym]
            n_ln, n_val, n_kind, n_keys = n_map[sym]
            if kind == n_kind and o_val != n_val:
                entry: dict[str, Any] = {
                    "file": rel_path,
                    "symbol": sym,
                    "edit_kind": f"{kind}_modified",
                    "lineno_old": o_ln,
                    "lineno_new": n_ln,
                    "old_expr": o_val,
                    "new_expr": n_val,
                }
                probes = _changed_dict_literals(o_val, n_val, o_keys | n_keys)
                if probes:
                    entry["probe_literals"] = probes
                out.append(entry)
    return out


def _collect_tree_constant_edits(old_files: dict[str, str], new_files: dict[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rel in sorted(set(old_files) & set(new_files)):
        out.extend(diff_constant_and_decorator_changes(old_files[rel], new_files[rel], rel_path=rel))
    return out
