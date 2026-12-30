"""Sandboxed Tier 2 differential callable runner (decorators, kwonly, async, generators, closures)."""

from __future__ import annotations

import ast
import itertools
import json
import tempfile
from pathlib import Path
from typing import Any

from tracelens.contracts import DomainAssumption, InputOrigin, ReplayOutcome, SemanticVerdict, VerdictStatus
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, EffectKind, FunctionEffectProfile
from tracelens.semantic.effect_scope import analyze_callable_effects, merge_effect_profiles
from tracelens.semantic.engine import format_domain_summary, make_semantic_evidence_id

_TIER2_WORKER_SCRIPT = r"""
import asyncio, contextlib, copy, inspect, io, itertools, json, os, sys
sys.path.insert(0, '/sandbox/snap')
try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        import mod_old, mod_new
except BaseException as imp_exc:
    print(json.dumps({'error': f'Module import failed in isolated snapshot: {type(imp_exc).__name__}: {imp_exc}'}))
    sys.exit(0)

cfg = json.loads(sys.argv[1])
fname = cfg['func_name']
max_items = int(cfg.get('max_items', 16))
isolate = bool(cfg.get('isolate_cases', False))
fn_old = getattr(mod_old, fname, None)
fn_new = getattr(mod_new, fname, None)
if fn_old is None or fn_new is None:
    print(json.dumps({'error': f'Callable {fname} not found'}))
    sys.exit(0)

def _invoke(fn, pos_names, kwonly_names, sample):
    pos_args = [copy.deepcopy(sample[p]) for p in pos_names if p in sample]
    kw_args = {k: copy.deepcopy(sample[k]) for k in kwonly_names if k in sample}
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            res = fn(*pos_args, **kw_args)
            if inspect.iscoroutine(res):
                res = asyncio.run(res)
            elif inspect.isgenerator(res):
                res = list(itertools.islice(res, max_items))
        return {'ok': True, 'repr': repr(res), 'type': type(res).__name__, 'val': res}
    except BaseException as exc:
        return {'ok': False, 'exc': f'{type(exc).__name__}: {exc}'}

def _eval_case(item, pos_names, kwonly_names):
    inputs = item['inputs']
    r1 = _invoke(fn_old, pos_names, kwonly_names, inputs)
    r2 = _invoke(fn_new, pos_names, kwonly_names, inputs)
    if r1['ok'] != r2['ok']:
        div = True
    elif not r1['ok']:
        div = r1['exc'].split(':', 1)[0] != r2['exc'].split(':', 1)[0]
    else:
        v1, v2 = r1['val'], r2['val']
        div = (v1 != v2) or (type(v1) is not type(v2))
    return div, r1, r2

def _eval_isolated(item, pos_names, kwonly_names):
    if not isolate:
        return _eval_case(item, pos_names, kwonly_names)
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        div, r1, r2 = _eval_case(item, pos_names, kwonly_names)
        raw = json.dumps({'div': div, 'r1': {'ok': r1['ok'], 'repr': r1.get('repr'), 'exc': r1.get('exc')}, 'r2': {'ok': r2['ok'], 'repr': r2.get('repr'), 'exc': r2.get('exc')}}, default=repr).encode('utf-8')
        os.write(w_fd, raw)
        os.close(w_fd)
        os._exit(0)
    os.close(w_fd)
    chunks = []
    while True:
        b = os.read(r_fd, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(r_fd)
    os.waitpid(pid, 0)
    d = json.loads(b''.join(chunks).decode('utf-8'))
    return d['div'], d['r1'], d['r2']

pos_names, kwonly_names = cfg['pos_names'], cfg['kwonly_names']
for item in cfg['cases']:
    div, r1, r2 = _eval_isolated(item, pos_names, kwonly_names)
    if div:
        print(json.dumps({'diverged': True, 'case': item, 'old': r1, 'new': r2}, default=repr))
        sys.exit(0)

print(json.dumps({'diverged': False, 'checked': len(cfg['cases'])}))
"""


def _extract_target_sig(src: str, func_name: str) -> tuple[list[str], list[str], set[str], dict[str, str], list[int]]:
    mod = ast.parse(src)
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in mod.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            fn_node = node
            break
    if fn_node is None:
        raise ValueError(f"Callable '{func_name}' not found")
    pos = [a.arg for a in fn_node.args.posonlyargs + fn_node.args.args]
    kwonly = [a.arg for a in fn_node.args.kwonlyargs]
    optional: set[str] = set(pos[-len(fn_node.args.defaults) :]) if fn_node.args.defaults else set()
    optional.update(a.arg for a, d in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults) if d is not None)
    ann_types = {a.arg: ast.unparse(a.annotation) for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs) if a.annotation is not None}
    ints = sorted({int(n.value) for n in ast.walk(fn_node) if isinstance(n, ast.Constant) and type(n.value) is int and -10000 <= n.value <= 10000})
    return pos, kwonly, optional, ann_types, ints[:6]


def infer_primary_callable_name(src: str) -> str | None:
    """Return the last top-level function/async-function name in `src` (excluding leading decorators/helpers)."""
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return None
    names = [n.name for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return names[-1] if names else None


def _values_for_param(param: str, ann: str | None, ints: list[int]) -> tuple[list[Any], InputOrigin]:
    if ann == "int" or param in ("n", "x", "y", "i", "price", "qty", "count", "factor", "scale"):
        origin = InputOrigin.TYPE_ANNOTATION if ann == "int" else InputOrigin.STATISTICALLY_INFERRED
        return list(dict.fromkeys([0, 1, -1, 2, *ints]))[:8], origin
    if ann == "bool":
        return [False, True], InputOrigin.TYPE_ANNOTATION
    if ann == "str":
        return ["", "a"], InputOrigin.TYPE_ANNOTATION
    return [0, 1, -1, "", None], InputOrigin.STATISTICALLY_INFERRED


def _build_probe_cases(
    pos: list[str], kwonly: list[str], optional: set[str], ann_types: dict[str, str],
    ints: list[int], contract_inputs: list[dict[str, Any]] | None, observed_inputs: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    cases = [{"inputs": dict(s), "origin": InputOrigin.EXPLICIT_CONTRACT.value} for s in (contract_inputs or ())]
    cases.extend({"inputs": dict(s), "origin": InputOrigin.RUNTIME_OBSERVED.value} for s in (observed_inputs or ()))
    all_params = [*pos, *kwonly]
    if not all_params:
        return [*cases, {"inputs": {}, "origin": InputOrigin.STATISTICALLY_INFERRED.value}]
    per_param, origins = [], []
    for p in all_params:
        vals, orig = _values_for_param(p, ann_types.get(p), ints)
        per_param.append(vals)
        origins.append(orig)
    origin = InputOrigin.TYPE_ANNOTATION if all(o == InputOrigin.TYPE_ANNOTATION for o in origins) else InputOrigin.STATISTICALLY_INFERRED
    if optional:
        req_p = [p for p in all_params if p not in optional]
        req_v = [v for p, v in zip(all_params, per_param) if p not in optional]
        if req_p:
            cases.extend({"inputs": dict(zip(req_p, c)), "origin": origin.value} for c in itertools.islice(itertools.product(*req_v), 16))
        else:
            cases.append({"inputs": {}, "origin": origin.value})
    cases.extend({"inputs": dict(zip(all_params, c)), "origin": origin.value} for c in itertools.islice(itertools.product(*per_param), 64))
    return cases


def _mk_tier2_verdict(
    src_old: str, src_new: str, dom: DomainAssumption, status: VerdictStatus, reason: str, *,
    input_origin: InputOrigin, witness: dict[str, Any] | None = None, replay: ReplayOutcome | None = None,
) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old=src_old.strip(), expr_new=src_new.strip(), status=status, reason=reason,
        assumptions=dom, solver_backend="sandbox-diff", solver_candidate=witness,
        verified_witness=witness, replay_outcome=replay,
        domain_summary=format_domain_summary(dom, extra="tier2_sandboxed_diff"),
        exceptions_modelled=True, evidence_id=make_semantic_evidence_id(src_old, src_new, status),
        input_origin=input_origin, analysis_tier="tier2_sandboxed_diff",
    )


def _decode_worker_verdict(
    src_old: str, src_new: str, dom: DomainAssumption, raw_stdout: str, cases: list[dict[str, Any]],
    *, eff_prof: FunctionEffectProfile | None = None,
) -> SemanticVerdict:
    out = json.loads(raw_stdout.strip())
    if out.get("error"):
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, str(out["error"]), input_origin=InputOrigin.UNEXECUTABLE)
    if out.get("diverged"):
        case = out["case"]
        witness, origin = dict(case["inputs"]), InputOrigin(case["origin"])
        ro = ReplayOutcome(
            inputs=witness, old_value_repr=out["old"].get("repr"), new_value_repr=out["new"].get("repr"),
            old_exception=out["old"].get("exc"), new_exception=out["new"].get("exc"), diverged=True,
        )
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.DIFFERENT,
            f"Sandboxed Tier 2 differential replay diverged ({origin.value}).",
            input_origin=origin, witness=witness, replay=ro,
        )
    fallback_orig = InputOrigin(cases[0]["origin"]) if cases else InputOrigin.STATISTICALLY_INFERRED
    notes = [f"No divergence observed across {out.get('checked', 0)} sandboxed inputs; sampling cannot prove equivalence."]
    if eff_prof and eff_prof.has_state_mutation:
        notes.append(f"Global/nonlocal state mutations detected ({eff_prof.format_chains({EffectKind.GLOBAL_MUTATION})}) and not compared.")
    if eff_prof and eff_prof.has_unresolved_dynamic:
        notes.append(f"Unresolved dynamic dispatch ({eff_prof.format_chains({EffectKind.UNRESOLVED_DYNAMIC})}).")
    return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNKNOWN, " ".join(notes), input_origin=fallback_orig)


def compare_callables_sandboxed(
    src_old: str, src_new: str, *, func_name: str, assumptions: DomainAssumption | None = None,
    sandbox: OsSandbox | None = None, contract_inputs: list[dict[str, Any]] | None = None,
    observed_inputs: list[dict[str, Any]] | None = None,
) -> SemanticVerdict:
    """Compare arbitrary Python callables strictly inside a verified OsSandbox (fail-closed)."""
    dom = assumptions or DomainAssumption()
    eff_prof = merge_effect_profiles(analyze_callable_effects(src_old, func_name), analyze_callable_effects(src_new, func_name))
    if eff_prof.has_blocking_sinks:
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.UNSUPPORTED,
            f"External/import/dynamic side-effect sinks detected ({eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))}); skipped Tier 2 execution.",
            input_origin=InputOrigin.UNEXECUTABLE,
        )
    sb = sandbox or OsSandbox()
    if not sb.is_available():
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, "OS-level sandbox unavailable; arbitrary Tier 2 execution disabled.", input_origin=InputOrigin.UNEXECUTABLE)
    try:
        pos_o, kw_o, opt_o, ann_o, ints_o = _extract_target_sig(src_old, func_name)
        pos_n, kw_n, opt_n, ann_n, ints_n = _extract_target_sig(src_new, func_name)
    except (SyntaxError, ValueError) as exc:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 signature extraction failed: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    if pos_o != pos_n or kw_o != kw_n:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Callable signatures differ: ({pos_o}, kw={kw_o}) vs ({pos_n}, kw={kw_n})", input_origin=InputOrigin.UNEXECUTABLE)
    cases = _build_probe_cases(pos_n, kw_n, opt_o | opt_n, {**ann_o, **ann_n}, sorted({*ints_o, *ints_n}), contract_inputs, observed_inputs)
    payload = json.dumps({"func_name": func_name, "pos_names": pos_n, "kwonly_names": kw_n, "max_items": max(4, dom.container_max_len), "isolate_cases": eff_prof.has_state_mutation, "cases": cases})
    with tempfile.TemporaryDirectory(prefix="tracelens_t2snap_") as snap_dir:
        Path(snap_dir, "mod_old.py").write_text(src_old, encoding="utf-8")
        Path(snap_dir, "mod_new.py").write_text(src_new, encoding="utf-8")
        try:
            res = sb.run_python_script(_TIER2_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=8.0)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Sandbox execution blocked: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    if res.returncode != 0 or not res.stdout.strip():
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 sandbox worker exited rc={res.returncode}.", input_origin=InputOrigin.UNEXECUTABLE)
    return _decode_worker_verdict(src_old, src_new, dom, res.stdout, cases, eff_prof=eff_prof)
