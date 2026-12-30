"""Caller CFG reachability path extraction for Stage 3.1 P3 backward inversion."""

from __future__ import annotations

import ast
import copy

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_binding import (
    CalleeSignature,
    bind_call_arguments,
    find_fn_node,
)
from tracelens.impact.propagation_cfg_models import (
    CallSiteCandidate,
    ExtractedCallerCfg,
    ForwardingHelper,
    PathState,
    expr_names,
    inline_helpers_in_expr,
)
from tracelens.semantic.cfg_models import (
    SUPPORTED_EXCEPTION_TYPES,
    and_expr,
    exc_matches_handler,
    handler_exc_names,
    not_expr,
    subst_expr,
    try_const_eval,
)
from tracelens.semantic.grammar import UnsupportedConstructError, is_str_container_enabled, validate_expr_node

_expr_names = expr_names
_inline_helpers_in_expr = inline_helpers_in_expr
_PathState = PathState


class _CallerCfgWalker:
    def __init__(
        self, callee_short: str, callee_sig: CalleeSignature, witness_keys: set[str],
        helpers: dict[str, ForwardingHelper], dom: DomainAssumption, max_loops: int, max_paths: int,
    ) -> None:
        self.callee_short, self.callee_sig, self.witness_keys = callee_short, callee_sig, witness_keys
        self.helpers, self.dom = helpers, dom
        self.max_loops, self.max_paths = max(0, min(max_loops, 4)), max(1, max_paths)
        self.sites: list[CallSiteCandidate] = []
        self.has_opaque_paths = self.has_opaque_exc = self.has_opaque_fin = False
        self.bounded_loop = self.unbounded_loop = self.budget_exhausted = False
        self.reasons: list[str] = []

    def _is_pure_expr(self, expr: ast.expr) -> tuple[bool, str]:
        if any(isinstance(n, ast.Call) for n in ast.walk(expr)):
            return False, "opaque_call_expr"
        try:
            validate_expr_node(ast.Expression(body=copy.deepcopy(expr)), assumptions=self.dom)
            return True, ""
        except UnsupportedConstructError as exc:
            return False, str(exc)

    def _scan_calls(self, node: ast.AST, st: _PathState, in_try: bool, depth: int = 0) -> None:
        for call in [n for n in ast.walk(node) if isinstance(n, ast.Call)]:
            lbl = call.func.id if isinstance(call.func, ast.Name) else (call.func.attr if isinstance(call.func, ast.Attribute) else None)
            if not lbl:
                continue
            if lbl != self.callee_short:
                self._maybe_expand_wrapper(call, lbl, st, in_try, depth)
                continue
            self._record_target_call(call, st, in_try)

    def _maybe_expand_wrapper(self, call: ast.Call, lbl: str, st: _PathState, in_try: bool, depth: int) -> None:
        if depth >= 2 or lbl not in self.helpers or any(isinstance(a, ast.Starred) for a in call.args) or call.keywords:
            return
        h = self.helpers[lbl]
        if len(call.args) != len(h.params):
            return
        w_env = {p: subst_expr(_inline_helpers_in_expr(a, self.helpers), st.env) for p, a in zip(h.params, call.args)}
        op_v = {p for p, expr in w_env.items() if _expr_names(expr) & st.opaque_vars}
        sub_state = _PathState(copy.deepcopy(st.guard), w_env, opaque_vars=op_v, opaque_reasons=list(st.opaque_reasons), bounded_by_loop=st.bounded_by_loop)
        self.walk(h.fn_node.body, [sub_state], in_loop=False, in_try=in_try, depth=depth + 1)

    def _record_target_call(self, call: ast.Call, st: _PathState, in_try: bool) -> None:
        binding = bind_call_arguments(call, self.callee_sig, self.witness_keys)
        reasons = list(st.opaque_reasons)
        bound_exprs: dict[str, ast.expr] = {}
        if _expr_names(st.guard) & st.opaque_vars:
            reasons.append("guard_depends_on_opaque_var")
        if binding.status != "ok":
            reasons.append(f"binding:{binding.status}:{binding.reason}")
        else:
            for p, raw_e in binding.bound_args.items():
                inl = _inline_helpers_in_expr(raw_e, self.helpers)
                sub = subst_expr(inl, st.env)
                if (_expr_names(inl) & st.opaque_vars) or any(isinstance(n, ast.Call) for n in ast.walk(sub)):
                    reasons.append(f"arg:{p}:unmodelled_expr")
                bound_exprs[p] = sub
        if reasons:
            self.has_opaque_paths = True
        self.sites.append(CallSiteCandidate(getattr(call, "lineno", 0), copy.deepcopy(st.guard), binding, bound_exprs, in_try, bool(reasons), tuple(dict.fromkeys(reasons)), st.bounded_by_loop))

    def walk(self, stmts: list[ast.stmt], states: list[_PathState], *, in_loop: bool = False, in_try: bool = False, depth: int = 0) -> list[_PathState]:
        cur = list(states)
        for node in stmts:
            norms, done = [s for s in cur if s.status == "normal"], [s for s in cur if s.status != "normal"]
            if not norms:
                break
            if len(norms) > self.max_paths:
                self.budget_exhausted = True
                self.reasons.append("path_budget_exceeded")
                norms = norms[: self.max_paths]
            cur = [*done, *self._step_stmt(node, norms, in_loop=in_loop, in_try=in_try, depth=depth)]
        return cur

    def _step_stmt(self, node: ast.stmt, norms: list[_PathState], *, in_loop: bool, in_try: bool, depth: int) -> list[_PathState]:
        if isinstance(node, ast.Pass) or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return norms
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return self._step_assign(node, norms, in_try, depth)
        if isinstance(node, ast.If):
            return self._step_if(node, norms, in_loop=in_loop, in_try=in_try, depth=depth)
        if isinstance(node, (ast.Return, ast.Raise)):
            return self._step_exit(node, norms, in_try, depth)
        if isinstance(node, (ast.Break, ast.Continue)) and in_loop:
            kind = "break" if isinstance(node, ast.Break) else "continue"
            return [_PathState(s.guard, dict(s.env), kind, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), bounded_by_loop=s.bounded_by_loop) for s in norms]
        if isinstance(node, ast.Try):
            return self._step_try(node, norms, in_loop=in_loop, depth=depth)
        if isinstance(node, (ast.For, ast.While)):
            return self._step_loop(node, norms, in_try=in_try, depth=depth)
        for s in norms:
            self._scan_calls(node, s, in_try, depth)
            if not isinstance(node, ast.Expr):
                self.has_opaque_paths = True
                s.opaque_reasons.append(f"unsupported_stmt:{type(node).__name__}")
        return norms

    def _step_assign(self, node: ast.Assign | ast.AnnAssign | ast.AugAssign, norms: list[_PathState], in_try: bool, depth: int) -> list[_PathState]:
        val = node.value
        tgt = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (None if isinstance(node, ast.Assign) else node.target)
        out: list[_PathState] = []
        for s in norms:
            ns = copy.deepcopy(s)
            if val is not None:
                self._scan_calls(val, ns, in_try, depth)
            if tgt is None or val is None or not isinstance(tgt, ast.Name):
                self.has_opaque_paths = True
                if isinstance(tgt, ast.Name):
                    ns.opaque_vars.add(tgt.id)
                ns.opaque_reasons.append("unsupported_assign_target")
                out.append(ns)
                continue
            inl = _inline_helpers_in_expr(val, self.helpers)
            sub = subst_expr(inl, ns.env)
            if isinstance(node, ast.AugAssign):
                sub = ast.BinOp(left=copy.deepcopy(ns.env.get(tgt.id, ast.Name(id=tgt.id, ctx=ast.Load()))), op=node.op, right=sub)
            ok_e, reason = self._is_pure_expr(sub)
            if (_expr_names(inl) & ns.opaque_vars) or not ok_e:
                ns.opaque_vars.add(tgt.id)
                ns.opaque_reasons.append(reason or "opaque_assign_dep")
            else:
                ns.opaque_vars.discard(tgt.id)
                ns.env[tgt.id] = sub
            out.append(ns)
        return out

    def _step_if(self, node: ast.If, norms: list[_PathState], *, in_loop: bool, in_try: bool, depth: int) -> list[_PathState]:
        out: list[_PathState] = []
        for s in norms:
            self._scan_calls(node.test, s, in_try, depth)
            inl = _inline_helpers_in_expr(node.test, self.helpers)
            test_sub = subst_expr(inl, s.env)
            ok_c, cval = try_const_eval(test_sub, {})
            if ok_c:
                out.extend(self.walk(node.body if bool(cval) else node.orelse, [s], in_loop=in_loop, in_try=in_try, depth=depth))
                continue
            ok_e, r_e = self._is_pure_expr(test_sub)
            op_r = list(s.opaque_reasons) + ([] if (ok_e and not (_expr_names(inl) & s.opaque_vars)) else [r_e or "opaque_if_guard"])
            tb = _PathState(and_expr(s.guard, test_sub), dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=list(op_r), bounded_by_loop=s.bounded_by_loop)
            eb = _PathState(and_expr(s.guard, not_expr(test_sub)), dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=list(op_r), bounded_by_loop=s.bounded_by_loop)
            out.extend(self.walk(node.body, [tb], in_loop=in_loop, in_try=in_try, depth=depth))
            out.extend(self.walk(node.orelse, [eb], in_loop=in_loop, in_try=in_try, depth=depth))
        return out

    def _step_exit(self, node: ast.Return | ast.Raise, norms: list[_PathState], in_try: bool, depth: int) -> list[_PathState]:
        out: list[_PathState] = []
        for s in norms:
            self._scan_calls(node, s, in_try, depth)
            if isinstance(node, ast.Return):
                out.append(_PathState(s.guard, dict(s.env), "return", subst_expr(node.value, s.env) if node.value else ast.Constant(value=None), opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), bounded_by_loop=s.bounded_by_loop))
            else:
                exc_t = node.exc.id if isinstance(node.exc, ast.Name) else (node.exc.func.id if isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name) else None)
                if exc_t not in SUPPORTED_EXCEPTION_TYPES:
                    self.has_opaque_exc = True
                out.append(_PathState(s.guard, dict(s.env), "raise", copy.deepcopy(node.exc), exc_t, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), bounded_by_loop=s.bounded_by_loop))
        return out

    def _step_try(self, node: ast.Try, norms: list[_PathState], *, in_loop: bool, depth: int) -> list[_PathState]:
        hspecs: list[tuple[tuple[str, ...], ast.ExceptHandler]] = []
        for h in node.handlers:
            try:
                hspecs.append((handler_exc_names(h), h))
            except UnsupportedConstructError:
                self.has_opaque_exc = True
                hspecs.append((("Exception",), h))
        try_out = self.walk(node.body, norms, in_loop=in_loop, in_try=True, depth=depth)
        if hspecs and self._body_may_raise_implicit(node.body, hspecs):
            self.has_opaque_exc = True
            for _, h in hspecs:
                self.walk(h.body, [_PathState(norms[0].guard, dict(norms[0].env), opaque_reasons=[*norms[0].opaque_reasons, "implicit_exception_handler"])], in_loop=in_loop, in_try=False, depth=depth)
        post_try, norm_after = [], []
        for b in try_out:
            if b.status == "normal":
                norm_after.append(b)
            elif b.status == "raise" and b.exc_type and (hit := next((h for hn, h in hspecs if exc_matches_handler(b.exc_type, hn)), None)):
                post_try.extend(self.walk(hit.body, [_PathState(b.guard, dict(b.env), opaque_vars=set(b.opaque_vars), opaque_reasons=list(b.opaque_reasons), bounded_by_loop=b.bounded_by_loop)], in_loop=in_loop, in_try=False, depth=depth))
            else:
                post_try.append(b)
        post_try.extend(self.walk(node.orelse, norm_after, in_loop=in_loop, in_try=False, depth=depth) if (norm_after and node.orelse) else norm_after)
        return self._run_finally(node.finalbody, post_try, in_loop=in_loop, depth=depth) if node.finalbody else post_try

    def _body_may_raise_implicit(self, body: list[ast.stmt], hspecs: list[tuple[tuple[str, ...], ast.ExceptHandler]]) -> bool:
        caught = {n for hn, _ in hspecs for n in hn}
        for st in body:
            for nd in ast.walk(st):
                if isinstance(nd, (ast.Call, ast.Subscript, ast.Attribute, ast.For, ast.AsyncFor)):
                    return True
                if isinstance(nd, ast.BinOp) and isinstance(nd.op, (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)) and ("Exception" in caught or caught & {"ZeroDivisionError", "ArithmeticError", "TypeError"}):
                    return True
                if is_str_container_enabled(self.dom) and isinstance(nd, ast.BinOp) and ("Exception" in caught or "TypeError" in caught):
                    return True
        return False

    def _run_finally(self, fin: list[ast.stmt], states: list[_PathState], *, in_loop: bool, depth: int) -> list[_PathState]:
        out: list[_PathState] = []
        for s in states:
            res = self.walk(fin, [_PathState(s.guard, dict(s.env), "normal", opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), bounded_by_loop=s.bounded_by_loop)], in_loop=in_loop, in_try=False, depth=depth)
            for rb in res:
                if any("unsupported_stmt:" in r for r in rb.opaque_reasons):
                    self.has_opaque_fin = True
                out.append(_PathState(rb.guard, rb.env, s.status, s.outcome_expr, s.exc_type, rb.opaque_vars, rb.opaque_reasons, rb.bounded_by_loop) if (rb.status == "normal" and s.status != "normal") else rb)
        return out

    def _step_loop(self, node: ast.For | ast.While, norms: list[_PathState], *, in_try: bool, depth: int) -> list[_PathState]:
        self._scan_calls(node.iter if isinstance(node, ast.For) else node.test, norms[0], in_try, depth)
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name) and isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Name) and node.iter.func.id == "range" and len(node.iter.args) == 1 and isinstance(node.iter.args[0], ast.Constant) and type(node.iter.args[0].value) is int:
            n_iter = max(0, node.iter.args[0].value)
            run_n = min(n_iter, self.max_loops)
            if n_iter > self.max_loops:
                self.bounded_loop = True
            active, done = list(norms), []
            for idx in range(run_n):
                nxt_active = []
                for rb in self.walk(node.body, [_PathState(s.guard, {**s.env, node.target.id: ast.Constant(value=idx)}, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), bounded_by_loop=n_iter > self.max_loops) for s in active], in_loop=True, in_try=in_try, depth=depth):
                    if rb.status in ("normal", "continue"):
                        nxt_active.append(_PathState(rb.guard, rb.env, opaque_vars=rb.opaque_vars, opaque_reasons=rb.opaque_reasons, bounded_by_loop=rb.bounded_by_loop))
                    elif rb.status == "break":
                        done.append(_PathState(rb.guard, rb.env, "normal", opaque_vars=rb.opaque_vars, opaque_reasons=rb.opaque_reasons, bounded_by_loop=rb.bounded_by_loop))
                    else:
                        done.append(rb)
                active = nxt_active
            if node.orelse and active:
                active = self.walk(node.orelse, active, in_loop=False, in_try=in_try, depth=depth)
            return [*done, *active]
        self.unbounded_loop = True
        for s in norms:
            self._scan_calls(node, s, in_try, depth)
        return [_PathState(s.guard, dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=[*s.opaque_reasons, "unbounded_loop"], bounded_by_loop=True) for s in norms]


def extract_caller_call_paths(
    src: str, caller_short: str, callee_short: str, callee_sig: CalleeSignature, witness_keys: set[str],
    *, forwarding_helpers: dict[str, ForwardingHelper] | None = None,
    dom: DomainAssumption | None = None, max_loop_iters: int = 4, max_paths: int = 16,
) -> ExtractedCallerCfg | None:
    """Walk caller AST along symbolic CFG paths and extract all call sites targeting `callee_short`."""
    fn, _ = find_fn_node(src, caller_short)
    if fn is None:
        return None
    params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs) if a.arg not in ("self", "cls")]
    walker = _CallerCfgWalker(callee_short, callee_sig, witness_keys, forwarding_helpers or {}, dom or DomainAssumption(), max_loop_iters, max_paths)
    walker.walk(fn.body, [_PathState(None, {p: ast.Name(id=p, ctx=ast.Load()) for p in params})])
    return ExtractedCallerCfg(
        call_sites=tuple(walker.sites), has_opaque_paths=walker.has_opaque_paths,
        has_opaque_exception_paths=walker.has_opaque_exc, has_opaque_finally=walker.has_opaque_fin,
        bounded_by_loop_cap=walker.bounded_loop, has_unbounded_loop=walker.unbounded_loop,
        budget_exhausted=walker.budget_exhausted, unresolved_reasons=tuple(dict.fromkeys(walker.reasons)),
    )
