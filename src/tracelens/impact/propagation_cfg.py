"""Caller CFG reachability path extraction for Stage 3.1 P3 backward inversion."""

from __future__ import annotations

import ast
import copy

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_binding import (
    CalleeSignature,
    bind_call_arguments,
    extract_callee_signature,
    find_fn_node,
)
from tracelens.impact.propagation_cfg_ctrl import (
    check_supported_raise_type,
    step_loop_stmt,
    step_try_stmt,
)
from tracelens.impact.propagation_cfg_expr import count_matching_calls_in_ast, scan_expr_calls
from tracelens.impact.propagation_cfg_models import (
    CallSiteCandidate,
    ExtractedCallerCfg,
    ForwardingHelper,
    PathState,
    expr_names,
    inline_helpers_in_expr,
)
from tracelens.semantic.cfg_models import (
    and_expr,
    not_expr,
    subst_expr,
    try_const_eval,
)
from tracelens.semantic.grammar import UnsupportedConstructError, validate_expr_node

_PathState = PathState


class _CallerCfgWalker:
    def __init__(
        self, callee_short: str, callee_sig: CalleeSignature, witness_keys: set[str],
        helpers: dict[str, ForwardingHelper], dom: DomainAssumption, max_loops: int, max_paths: int,
        callee_sym: str | None = None, root_aliases: dict[str, str] | None = None, truncated_helpers: frozenset[str] = frozenset(),
    ) -> None:
        self.callee_short, self.callee_sig, self.witness_keys = callee_short, callee_sig, witness_keys
        self.callee_sym, self.root_aliases, self.truncated_helpers = callee_sym, root_aliases or {}, truncated_helpers
        self.helpers, self.dom = helpers, dom
        self.max_loops, self.max_paths = max(0, min(max_loops, 4)), max(1, max_paths)
        self.sites: list[CallSiteCandidate] = []
        self.has_opaque_paths = self.has_opaque_exc = self.has_opaque_fin = False
        self.bounded_loop = self.unbounded_loop = self.budget_exhausted = False
        self.has_deferred_calls = self.incomplete_helper_expansion = False
        self.target_calls_seen = self.dead_bypassed_calls = 0
        self.reasons: list[str] = []

    def _is_pure_expr(self, expr: ast.expr) -> tuple[bool, str]:
        if any(isinstance(n, ast.Call) for n in ast.walk(expr)):
            return False, "opaque_call_expr"
        try:
            validate_expr_node(ast.Expression(body=copy.deepcopy(expr)), assumptions=self.dom)
            return True, ""
        except UnsupportedConstructError as exc:
            return False, str(exc)

    def _expand_wrapper(self, call: ast.Call, h: ForwardingHelper, st: _PathState, in_try: bool, depth: int) -> None:
        if depth >= 2 or h.truncated or not h.is_pure:
            self.has_opaque_paths = self.incomplete_helper_expansion = True
            self.reasons.append(f"helper_expansion_incomplete:{h.sym or h.name}")
            return
        if h.sig is not None:
            if h.sig.has_vararg or h.sig.has_kwarg:
                self.has_opaque_paths = self.incomplete_helper_expansion = True
                self.reasons.append(f"helper_variadic_unsupported:{h.sym or h.name}")
                return
            binding = bind_call_arguments(call, h.sig, set(h.sig.all_named_params))
            if binding.status != "ok":
                self.has_opaque_paths = self.incomplete_helper_expansion = True
                self.reasons.append(f"helper_binding:{binding.status}:{binding.reason}")
                return
            raw_map = binding.bound_args
        else:
            if any(isinstance(a, ast.Starred) for a in call.args) or call.keywords or len(call.args) != len(h.params):
                self.has_opaque_paths = self.incomplete_helper_expansion = True
                self.reasons.append(f"helper_arity_or_kw_mismatch:{h.name}")
                return
            raw_map = dict(zip(h.params, call.args))
        w_env = {p: subst_expr(inline_helpers_in_expr(a, self.helpers, aliases=self.root_aliases), st.env) for p, a in raw_map.items()}
        op_v = {p for p, expr in w_env.items() if expr_names(expr) & st.opaque_vars}
        op_vr = {p: next((st.opaque_var_reasons[v] for v in expr_names(expr) & st.opaque_vars if v in st.opaque_var_reasons), "opaque_dep") for p, expr in w_env.items() if expr_names(expr) & st.opaque_vars}
        sub_state = _PathState(copy.deepcopy(st.guard), w_env, opaque_vars=op_v, opaque_reasons=list(st.opaque_reasons), opaque_var_reasons=op_vr, bounded_by_loop=st.bounded_by_loop)
        self.walk(h.fn_node.body, [sub_state], in_loop=False, in_try=in_try, depth=depth + 1, aliases=h.aliases or self.root_aliases)

    def _record_target_call(self, call: ast.Call, st: _PathState, in_try: bool, aliases: dict[str, str]) -> None:
        binding = bind_call_arguments(call, self.callee_sig, self.witness_keys)
        reasons = list(st.opaque_reasons)
        bound_exprs: dict[str, ast.expr] = {}
        for gv in expr_names(st.guard) & st.opaque_vars:
            reasons.append(st.opaque_var_reasons.get(gv, "guard_depends_on_opaque_var"))
        if binding.status != "ok":
            reasons.append(f"binding:{binding.status}:{binding.reason}")
        else:
            for p, raw_e in binding.bound_args.items():
                inl = inline_helpers_in_expr(raw_e, self.helpers, aliases=aliases)
                sub = subst_expr(inl, st.env)
                for av in expr_names(inl) & st.opaque_vars:
                    reasons.append(st.opaque_var_reasons.get(av, f"arg:{p}:unmodelled_expr"))
                if any(isinstance(n, ast.Call) for n in ast.walk(sub)):
                    reasons.append(f"arg:{p}:unmodelled_expr")
                bound_exprs[p] = sub
        if reasons:
            self.has_opaque_paths = True
        self.sites.append(CallSiteCandidate(getattr(call, "lineno", 0), copy.deepcopy(st.guard), binding, bound_exprs, in_try, bool(reasons), tuple(dict.fromkeys(reasons)), st.bounded_by_loop))

    def walk(
        self, stmts: list[ast.stmt], states: list[_PathState], *, in_loop: bool = False,
        in_try: bool = False, depth: int = 0, aliases: dict[str, str] | None = None,
    ) -> list[_PathState]:
        cur = list(states)
        cur_aliases = self.root_aliases if aliases is None else aliases
        for idx, node in enumerate(stmts):
            norms, done = [s for s in cur if s.status == "normal"], [s for s in cur if s.status != "normal"]
            if not norms:
                self.dead_bypassed_calls += count_matching_calls_in_ast(stmts[idx:], self.callee_short, cur_aliases, self.callee_sym)
                break
            if len(norms) > self.max_paths:
                self.budget_exhausted = True
                self.reasons.append("path_budget_exceeded")
                norms = norms[: self.max_paths]
            cur = [*done, *self._step_stmt(node, norms, in_loop=in_loop, in_try=in_try, depth=depth, aliases=cur_aliases)]
        return cur

    def _step_stmt(
        self, node: ast.stmt, norms: list[_PathState], *, in_loop: bool, in_try: bool, depth: int, aliases: dict[str, str],
    ) -> list[_PathState]:
        if isinstance(node, ast.Pass) or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return norms
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return self._step_assign(node, norms, in_try, depth, aliases)
        if isinstance(node, ast.If):
            return self._step_if(node, norms, in_loop=in_loop, in_try=in_try, depth=depth, aliases=aliases)
        if isinstance(node, (ast.Return, ast.Raise)):
            return self._step_exit(node, norms, in_try, depth, aliases)
        if isinstance(node, (ast.Break, ast.Continue)) and in_loop:
            kind = "break" if isinstance(node, ast.Break) else "continue"
            return [_PathState(s.guard, dict(s.env), kind, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop) for s in norms]
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            for s in norms:
                s.opaque_vars.update(node.names)
                for nm in node.names:
                    s.opaque_var_reasons[nm] = f"global_or_nonlocal:{nm}"
            return norms
        if isinstance(node, ast.Try):
            return step_try_stmt(self, node, norms, in_loop=in_loop, depth=depth, aliases=aliases)
        if isinstance(node, (ast.For, ast.While)):
            return step_loop_stmt(self, node, norms, in_try=in_try, depth=depth, aliases=aliases)
        for s in norms:
            scan_expr_calls(self, node, s, in_try, depth, aliases)
            if not isinstance(node, ast.Expr):
                self.has_opaque_paths = True
                s.opaque_reasons.append(f"unsupported_stmt:{type(node).__name__}")
        return norms

    def _step_assign(self, node: ast.Assign | ast.AnnAssign | ast.AugAssign, norms: list[_PathState], in_try: bool, depth: int, aliases: dict[str, str]) -> list[_PathState]:
        val = node.value
        tgt = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (None if isinstance(node, ast.Assign) else node.target)
        out: list[_PathState] = []
        for s in norms:
            ns = copy.deepcopy(s)
            if val is not None:
                scan_expr_calls(self, val, ns, in_try, depth, aliases)
            if tgt is None or val is None or not isinstance(tgt, ast.Name):
                self.has_opaque_paths = True
                if isinstance(tgt, ast.Name):
                    ns.opaque_vars.add(tgt.id)
                    ns.opaque_var_reasons[tgt.id] = "unsupported_assign_target"
                ns.opaque_reasons.append("unsupported_assign_target")
                out.append(ns)
                continue
            inl = inline_helpers_in_expr(val, self.helpers, aliases=aliases)
            sub = subst_expr(inl, ns.env)
            if isinstance(node, ast.AugAssign):
                sub = ast.BinOp(left=copy.deepcopy(ns.env.get(tgt.id, ast.Name(id=tgt.id, ctx=ast.Load()))), op=node.op, right=sub)
            ok_e, reason = self._is_pure_expr(sub)
            if (expr_names(inl) & ns.opaque_vars) or not ok_e:
                ns.opaque_vars.add(tgt.id)
                ns.opaque_var_reasons[tgt.id] = reason or "opaque_assign_dep"
            else:
                ns.opaque_vars.discard(tgt.id)
                ns.opaque_var_reasons.pop(tgt.id, None)
                ns.env[tgt.id] = sub
            out.append(ns)
        return out

    def _step_if(self, node: ast.If, norms: list[_PathState], *, in_loop: bool, in_try: bool, depth: int, aliases: dict[str, str]) -> list[_PathState]:
        out: list[_PathState] = []
        for s in norms:
            scan_expr_calls(self, node.test, s, in_try, depth, aliases)
            inl = inline_helpers_in_expr(node.test, self.helpers, aliases=aliases)
            test_sub = subst_expr(inl, s.env)
            ok_c, cval = try_const_eval(test_sub, {})
            if ok_c:
                live, dead = (node.body, node.orelse) if bool(cval) else (node.orelse, node.body)
                self.dead_bypassed_calls += count_matching_calls_in_ast(dead, self.callee_short, aliases, self.callee_sym)
                out.extend(self.walk(live, [s], in_loop=in_loop, in_try=in_try, depth=depth, aliases=aliases))
                continue
            ok_e, r_e = self._is_pure_expr(test_sub)
            op_r = list(s.opaque_reasons) + ([] if (ok_e and not (expr_names(inl) & s.opaque_vars)) else [r_e or "opaque_if_guard"])
            tb = _PathState(and_expr(s.guard, test_sub), dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=list(op_r), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop)
            eb = _PathState(and_expr(s.guard, not_expr(test_sub)), dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=list(op_r), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop)
            out.extend(self.walk(node.body, [tb], in_loop=in_loop, in_try=in_try, depth=depth, aliases=aliases))
            out.extend(self.walk(node.orelse, [eb], in_loop=in_loop, in_try=in_try, depth=depth, aliases=aliases))
        return out

    def _step_exit(self, node: ast.Return | ast.Raise, norms: list[_PathState], in_try: bool, depth: int, aliases: dict[str, str]) -> list[_PathState]:
        out: list[_PathState] = []
        for s in norms:
            scan_expr_calls(self, node, s, in_try, depth, aliases)
            if isinstance(node, ast.Return):
                val_sub = subst_expr(node.value, s.env) if node.value else ast.Constant(value=None)
                out.append(_PathState(s.guard, dict(s.env), "return", val_sub, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop))
            else:
                if not check_supported_raise_type(node.exc):
                    self.has_opaque_exc = True
                exc_t = node.exc.id if isinstance(node.exc, ast.Name) else (node.exc.func.id if isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name) else None)
                out.append(_PathState(s.guard, dict(s.env), "raise", copy.deepcopy(node.exc), exc_t, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop))
        return out


def extract_caller_call_paths(
    src: str, caller_short: str, callee_short: str, callee_sig: CalleeSignature, witness_keys: set[str],
    *, forwarding_helpers: dict[str, ForwardingHelper] | None = None,
    dom: DomainAssumption | None = None, max_loop_iters: int = 4, max_paths: int = 16,
    callee_sym: str | None = None, caller_aliases: dict[str, str] | None = None, truncated_helpers: frozenset[str] = frozenset(),
) -> ExtractedCallerCfg | None:
    """Walk caller AST along symbolic CFG paths and extract all call sites targeting `callee_short`."""
    fn, _ = find_fn_node(src, caller_short)
    if fn is None:
        return None
    sig = extract_callee_signature(src, caller_short)
    params = list(sig.all_named_params) if sig is not None else [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
    walker = _CallerCfgWalker(callee_short, callee_sig, witness_keys, forwarding_helpers or {}, dom or DomainAssumption(), max_loop_iters, max_paths, callee_sym=callee_sym, root_aliases=caller_aliases, truncated_helpers=truncated_helpers)
    def_exprs = [*fn.args.defaults, *(d for d in fn.args.kw_defaults if d is not None), *fn.decorator_list]
    if any(isinstance(sub, ast.Call) for expr in def_exprs for sub in ast.walk(expr)):
        walker.has_opaque_paths = True
        walker.reasons.append("definition_time_call_in_default_or_decorator")
    walker.walk(fn.body, [_PathState(None, {p: ast.Name(id=p, ctx=ast.Load()) for p in params})])
    clean_complete = (
        (walker.target_calls_seen > 0 or walker.dead_bypassed_calls > 0)
        and not (walker.has_opaque_paths or walker.has_opaque_exc or walker.has_opaque_fin or walker.bounded_loop or walker.unbounded_loop or walker.budget_exhausted or walker.has_deferred_calls or walker.incomplete_helper_expansion or walker.truncated_helpers)
    )
    return ExtractedCallerCfg(
        call_sites=tuple(walker.sites), has_opaque_paths=walker.has_opaque_paths,
        has_opaque_exception_paths=walker.has_opaque_exc, has_opaque_finally=walker.has_opaque_fin,
        bounded_by_loop_cap=walker.bounded_loop, has_unbounded_loop=walker.unbounded_loop,
        budget_exhausted=walker.budget_exhausted, unresolved_reasons=tuple(dict.fromkeys(walker.reasons)),
        dead_bypassed_calls=walker.dead_bypassed_calls, has_deferred_calls=walker.has_deferred_calls,
        incomplete_helper_expansion=walker.incomplete_helper_expansion, all_syntactic_calls_accounted=clean_complete,
    )
