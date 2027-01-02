"""Sandboxed Tier 2 differential callable runner (methods, nondeterminism, multi-witness)."""

from __future__ import annotations

import ast
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from tracelens.contracts import DomainAssumption, InputOrigin, ReplayOutcome, SemanticVerdict, VerdictStatus
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, EffectKind, FunctionEffectProfile
from tracelens.semantic.effect_scope import analyze_callable_effects, merge_effect_profiles
from tracelens.semantic.engine import format_domain_summary, make_semantic_evidence_id
from tracelens.semantic.input_explorer import explore_callable_inputs
from tracelens.semantic.nondeterminism import StabilityClassification, classify_repeated_runs

_TIER2_WORKER_SCRIPT = r"""
import asyncio, contextlib, copy, importlib, inspect, io, itertools, json, math, os, re, struct, sys
cfg = json.loads(sys.argv[1])
mod_name = cfg.get('module_name')
try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        if mod_name:
            sys.path.insert(0, '/sandbox/snap/pkg_old')
            mod_old = importlib.import_module(mod_name)
            for k in list(sys.modules):
                if k == mod_name or k.startswith(mod_name + '.'):
                    del sys.modules[k]
            sys.path.pop(0)
            sys.path.insert(0, '/sandbox/snap/pkg_new')
            mod_new = importlib.import_module(mod_name)
        else:
            sys.path.insert(0, '/sandbox/snap')
            import mod_old, mod_new
except BaseException as imp_exc:
    print('__TRACELENS_RESULT__' + json.dumps({'error': f'Module import failed in isolated snapshot: {type(imp_exc).__name__}: {imp_exc}'}))
    sys.exit(0)

class _TLStrProxy:
    __class__ = str
    def __html__(self):
        return '<b>ok</b>'
    def __repr__(self):
        return '<TLStrProxy>'

def _decode_probe_val(v):
    if isinstance(v, dict) and v.get('__tracelens_proxy__') == 'str_html':
        return _TLStrProxy()
    return v
fname, kind = cfg['func_name'], cfg.get('callable_kind', 'function')
max_items = int(cfg.get('max_items', 16))
isolate = bool(cfg.get('isolate_cases', False))
repeat_runs = max(1, int(cfg.get('repeat_runs', 3)))
max_witnesses = max(1, int(cfg.get('max_witnesses', 1)))

def _resolve(mod):
    if '.' not in fname:
        return getattr(mod, fname, None)
    cname, mname = fname.split('.', 1)
    cls = getattr(mod, cname, None)
    if cls is None:
        return None
    if kind in ('instance_zero_arg', 'property_zero_arg'):
        return getattr(cls(), mname, None)
    return getattr(cls, mname, None)

def _val_tok(v):
    if v is None or isinstance(v, (bool, int, str)):
        return [type(v).__name__, v]
    if isinstance(v, float):
        return ['float_nan'] if math.isnan(v) else ['float_bits', struct.pack('!d', v).hex()]
    if isinstance(v, (list, tuple)):
        return [type(v).__name__, [_val_tok(x) for x in v]]
    if isinstance(v, dict):
        return ['dict', sorted(([_val_tok(k), _val_tok(val)] for k, val in v.items()), key=lambda p: json.dumps(p, sort_keys=True))]
    return [type(v).__qualname__, re.sub(r'0x[0-9a-fA-F]+', '0xADDR', repr(v))]

def _invoke_once(mod, pos_names, kwonly_names, sample):
    ob, eb = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
            fn = _resolve(mod)
            if fn is None:
                return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'Callable {fname} not found', 'exc': f'AttributeError: Callable {fname} not found', 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
            pos_args = [_decode_probe_val(copy.deepcopy(sample[p])) for p in pos_names if p in sample]
            kw_args = {k: _decode_probe_val(copy.deepcopy(sample[k])) for k in kwonly_names if k in sample}
            if kind == 'property_zero_arg':
                res = fn
                if inspect.iscoroutine(res):
                    res = asyncio.run(res)
            else:
                res = fn(*pos_args, **kw_args)
                if inspect.iscoroutine(res):
                    res = asyncio.run(res)
                elif inspect.isgenerator(res) or (hasattr(res, '__next__') and hasattr(res, '__iter__') and not isinstance(res, io.IOBase)):
                    res = list(itertools.islice(res, max_items))
            return {'ok': True, 'repr': repr(res), 'type': type(res).__name__, 'val_token': _val_tok(res), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
    except BaseException as exc:
        et, em = type(exc).__qualname__, str(exc)
        return {'ok': False, 'exc_type': et, 'exc_msg': em, 'exc': f'{et}: {em}', 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}

def _key(r, reason=''):
    if not r['ok']:
        exc_msg = '' if ('cross_type_probe:' in reason and r['exc_type'] == 'TypeError') else r['exc_msg']
        return json.dumps([False, r['exc_type'], exc_msg, r['stdout'], r['stderr']], sort_keys=True)
    return json.dumps([True, r['val_token'], r['stdout'], r['stderr']], sort_keys=True)

def _eval_isolated(item, pos_names, kwonly_names):
    inputs = item['inputs']
    if not isolate:
        return _invoke_once(mod_old, pos_names, kwonly_names, inputs), _invoke_once(mod_new, pos_names, kwonly_names, inputs)
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        r1 = _invoke_once(mod_old, pos_names, kwonly_names, inputs)
        r2 = _invoke_once(mod_new, pos_names, kwonly_names, inputs)
        os.write(w_fd, json.dumps({'r1': r1, 'r2': r2}, default=repr).encode('utf-8'))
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
    return d['r1'], d['r2']

pos_names, kwonly_names = cfg['pos_names'], cfg['kwonly_names']
checked_origins, checked_reasons, witnesses, nondet_cases, seen_sigs = [], [], [], [], set()
for item in cfg['cases']:
    old_runs, new_runs = [], []
    for _ in range(repeat_runs):
        r1, r2 = _eval_isolated(item, pos_names, kwonly_names)
        old_runs.append(r1)
        new_runs.append(r2)
    checked_origins.append(item.get('origin', 'statistically_inferred'))
    checked_reasons.append(item.get('selection_reason', 'unknown'))
    reason_str = str(item.get('selection_reason', ''))
    ok_keys, nk_keys = [_key(x, reason_str) for x in old_runs], [_key(x, reason_str) for x in new_runs]
    if len(set(ok_keys)) > 1 or len(set(nk_keys)) > 1:
        nondet_cases.append({'case': item, 'old_runs': old_runs, 'new_runs': new_runs})
        continue
    if ok_keys[0] != nk_keys[0]:
        sig = (ok_keys[0], nk_keys[0])
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            witnesses.append({'case': item, 'old': old_runs[0], 'new': new_runs[0], 'old_runs': old_runs, 'new_runs': new_runs})
            if len(witnesses) >= max_witnesses:
                break

print('__TRACELENS_RESULT__' + json.dumps({
    'diverged': bool(witnesses),
    'witnesses': witnesses,
    'nondet_cases': nondet_cases,
    'checked': len(checked_origins),
    'checked_origins': checked_origins,
    'checked_reasons': checked_reasons,
    'repeat_runs': repeat_runs,
}, default=repr))
"""


def _decorator_names(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
    return names


def _supports_zero_arg_instance(
    cls_node: ast.ClassDef, mod: ast.Module | None = None, _seen: set[str] | None = None,
) -> tuple[bool, str]:
    seen = set(_seen or ())
    if cls_node.name in seen:
        return False, f"Class '{cls_node.name}' has cyclic inheritance."
    seen.add(cls_node.name)
    local_classes = {n.name: n for n in mod.body if isinstance(n, ast.ClassDef)} if mod is not None else {}
    for b in cls_node.bases:
        if isinstance(b, ast.Name) and b.id == "object":
            continue
        if isinstance(b, ast.Name) and b.id in local_classes:
            ok_b, msg_b = _supports_zero_arg_instance(local_classes[b.id], mod, seen)
            if not ok_b:
                return False, msg_b
            continue
        return False, f"Class '{cls_node.name}' inherits from external base classes; cannot safely auto-instantiate."
    for node in cls_node.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "__new__":
            return False, f"Class '{cls_node.name}' defines custom __new__; cannot safely auto-instantiate."
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "__init__":
            pos_after_self = node.args.posonlyargs + node.args.args[1:]
            req_pos = len(pos_after_self) - len(node.args.defaults)
            req_kw = sum(1 for d in node.args.kw_defaults if d is None)
            if req_pos > 0 or req_kw > 0 or node.args.vararg is not None or node.args.kwarg is not None:
                return False, f"Class '{cls_node.name}.__init__' requires constructor arguments; unsupported receiver state."
    return True, ""


def _find_target_node(mod: ast.Module, func_name: str) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]:
    if "." not in func_name:
        for node in mod.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
                return node, "function"
        raise ValueError(f"Callable '{func_name}' not found")
    cls_name, method_name = func_name.split(".", 1)
    for node in mod.body:
        if isinstance(node, ast.ClassDef) and node.name == cls_name:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                    decs = _decorator_names(item)
                    if "staticmethod" in decs:
                        return item, "staticmethod"
                    if "classmethod" in decs:
                        return item, "classmethod"
                    if "property" in decs:
                        ok, msg = _supports_zero_arg_instance(node, mod)
                        if not ok:
                            raise ValueError(msg)
                        return item, "property_zero_arg"
                    ok, msg = _supports_zero_arg_instance(node, mod)
                    if not ok:
                        raise ValueError(msg)
                    return item, "instance_zero_arg"
    raise ValueError(f"Method '{func_name}' not found")


def _extract_target_sig(
    src: str, func_name: str,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, list[str], list[str], set[str], dict[str, str], str]:
    mod = ast.parse(src)
    fn_node, kind = _find_target_node(mod, func_name)
    pos = [a.arg for a in fn_node.args.posonlyargs + fn_node.args.args]
    drop_first = kind in ("classmethod", "instance_zero_arg", "property_zero_arg") and bool(pos)
    if drop_first:
        pos = pos[1:]
    kwonly = [a.arg for a in fn_node.args.kwonlyargs]
    optional: set[str] = set(pos[-len(fn_node.args.defaults) :]) if fn_node.args.defaults else set()
    optional.update(a.arg for a, d in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults) if d is not None)
    ann_names = set(pos) | set(kwonly)
    ann_types = {
        a.arg: ast.unparse(a.annotation)
        for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)
        if a.annotation is not None and a.arg in ann_names
    }
    return fn_node, pos, kwonly, optional, ann_types, kind


def infer_primary_callable_name(src: str) -> str | None:
    """Return the last top-level function/async-function name (or Class.method) in `src`."""
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return None
    names = [n.name for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if names:
        return names[-1]
    for node in reversed(mod.body):
        if isinstance(node, ast.ClassDef):
            methods = [m.name for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name != "__init__"]
            if methods:
                return f"{node.name}.{methods[-1]}"
    return None


def _mk_tier2_verdict(
    src_old: str, src_new: str, dom: DomainAssumption, status: VerdictStatus, reason: str, *,
    input_origin: InputOrigin, witness: dict[str, Any] | None = None, replay: ReplayOutcome | None = None,
    nondeterminism: dict[str, Any] | None = None, additional_witnesses: tuple[dict[str, Any], ...] = (),
) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old=src_old.strip(), expr_new=src_new.strip(), status=status, reason=reason,
        assumptions=dom, solver_backend="sandbox-diff", solver_candidate=witness,
        verified_witness=witness, replay_outcome=replay,
        domain_summary=format_domain_summary(dom, extra="tier2_sandboxed_diff"),
        exceptions_modelled=True, evidence_id=make_semantic_evidence_id(src_old, src_new, status),
        input_origin=input_origin, analysis_tier="tier2_sandboxed_diff",
        nondeterminism=nondeterminism, additional_witnesses=additional_witnesses,
    )


def _decode_nondet_verdict(
    src_old: str, src_new: str, dom: DomainAssumption, nondet_cases: list[dict[str, Any]],
    checked: int, origins_str: str, reasons_str: str, fallback_orig: InputOrigin,
) -> SemanticVerdict:
    first = nondet_cases[0]
    obs = classify_repeated_runs(list(first.get("old_runs") or ()), list(first.get("new_runs") or ()))
    reason = (
        f"Nondeterministic behaviour detected ({obs.stability.value}: {obs.detail}) "
        f"across {checked} executed inputs (origins: {origins_str}; reasons: {reasons_str}); "
        "difference cannot be attributed to a deterministic code regression."
    )
    return _mk_tier2_verdict(
        src_old, src_new, dom, VerdictStatus.UNKNOWN, reason,
        input_origin=fallback_orig, nondeterminism=obs.to_dict(),
    )


def _parse_worker_output(raw_stdout: str) -> dict[str, Any] | None:
    marker = "__TRACELENS_RESULT__"
    candidates: list[str] = []
    if marker in raw_stdout:
        candidates.append(raw_stdout.rsplit(marker, 1)[1].strip())
    stripped = raw_stdout.strip()
    if stripped:
        candidates.append(stripped)
    for line in reversed(raw_stdout.splitlines()):
        if line.strip():
            candidates.append(line.strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _decode_worker_verdict(
    src_old: str, src_new: str, dom: DomainAssumption, raw_stdout: str, cases: list[dict[str, Any]],
    *, eff_prof: FunctionEffectProfile | None = None,
) -> SemanticVerdict:
    out = _parse_worker_output(raw_stdout)
    if out is None:
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.UNSUPPORTED,
            "Tier 2 sandbox worker produced malformed JSON output; verdict unavailable.",
            input_origin=InputOrigin.UNEXECUTABLE,
        )
    if out.get("error"):
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, str(out["error"]), input_origin=InputOrigin.UNEXECUTABLE)
    checked = int(out.get("checked", 0))
    repeat_runs = int(out.get("repeat_runs", 1))
    executed_origins = [str(o) for o in (out.get("checked_origins") or [])]
    executed_reasons = [str(r) for r in (out.get("checked_reasons") or [])]
    if not executed_origins and checked > 0:
        executed_origins = [str(c.get("origin", InputOrigin.STATISTICALLY_INFERRED.value)) for c in cases[:checked]]
        executed_reasons = [str(c.get("selection_reason", "unknown")) for c in cases[:checked]]
    distinct_origins = list(dict.fromkeys(executed_origins))
    distinct_reasons = list(dict.fromkeys(executed_reasons))
    fallback_orig = InputOrigin(distinct_origins[0]) if distinct_origins else InputOrigin.STATISTICALLY_INFERRED
    origins_str = ", ".join(distinct_origins) or "none"
    reasons_str = ", ".join(distinct_reasons[:12]) + (", ..." if len(distinct_reasons) > 12 else "")

    witnesses = list(out.get("witnesses") or ())
    nondet_cases = list(out.get("nondet_cases") or ())
    if witnesses:
        w0 = witnesses[0]
        case = w0["case"]
        witness, origin = dict(case["inputs"]), InputOrigin(case["origin"])
        obs = classify_repeated_runs(list(w0.get("old_runs") or ()), list(w0.get("new_runs") or ()))
        ro = ReplayOutcome(
            inputs=witness, old_value_repr=w0["old"].get("repr"), new_value_repr=w0["new"].get("repr"),
            old_exception=w0["old"].get("exc"), new_exception=w0["new"].get("exc"), diverged=True,
        )
        extra = tuple(
            {"inputs": dict(w["case"]["inputs"]), "origin": w["case"]["origin"], "selection_reason": w["case"].get("selection_reason"),
             "old_repr": w["old"].get("repr"), "new_repr": w["new"].get("repr"), "old_exc": w["old"].get("exc"), "new_exc": w["new"].get("exc")}
            for w in witnesses[1:]
        )
        sel_reason = str(case.get("selection_reason") or origin.value)
        nondet_note = f" ({len(nondet_cases)} other input(s) exhibited nondeterminism.)" if nondet_cases else ""
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.DIFFERENT,
            f"Sandboxed Tier 2 differential replay diverged ({origin.value}; {sel_reason}; {repeat_runs}x consistent).{nondet_note}",
            input_origin=origin, witness=witness, replay=ro, nondeterminism=obs.to_dict(), additional_witnesses=extra,
        )
    if nondet_cases:
        return _decode_nondet_verdict(src_old, src_new, dom, nondet_cases, checked, origins_str, reasons_str or "none", fallback_orig)
    notes = [
        f"No divergence observed across {checked} executed sandboxed inputs ({repeat_runs}x repeat runs; "
        f"origins: {origins_str}; reasons: {reasons_str or 'none'}); bounded sampling cannot prove equivalence or determinism."
    ]
    if eff_prof and eff_prof.has_state_mutation:
        notes.append(f"Global/nonlocal state mutations detected ({eff_prof.format_chains({EffectKind.GLOBAL_MUTATION})}) and not compared.")
    if eff_prof and eff_prof.has_unresolved_dynamic:
        notes.append(f"Unresolved dynamic dispatch ({eff_prof.format_chains({EffectKind.UNRESOLVED_DYNAMIC})}).")
    stable_obs = classify_repeated_runs([{"ok": True, "val": 0}] * repeat_runs, [{"ok": True, "val": 0}] * repeat_runs) if checked > 0 else None
    nondet_dict = {**stable_obs.to_dict(), "stability": StabilityClassification.STABLE_EQUAL.value} if stable_obs else None
    return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNKNOWN, " ".join(notes), input_origin=fallback_orig, nondeterminism=nondet_dict)


def _strip_docstrings_tree(src: str) -> ast.Module | None:
    if "__doc__" in src or "getdoc" in src:
        return None
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return None
    for node in ast.walk(mod):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                node.body = node.body[1:]
    return mod


def _is_docstring_only_diff(src_old: str, src_new: str) -> bool:
    if src_old.strip() == src_new.strip():
        return False
    o_mod, n_mod = _strip_docstrings_tree(src_old), _strip_docstrings_tree(src_new)
    return o_mod is not None and n_mod is not None and ast.dump(o_mod) == ast.dump(n_mod)


def compare_callables_sandboxed(
    src_old: str, src_new: str, *, func_name: str, assumptions: DomainAssumption | None = None,
    sandbox: OsSandbox | None = None, contract_inputs: list[dict[str, Any]] | None = None,
    observed_inputs: list[dict[str, Any]] | None = None,
    repeat_runs: int = 3, max_witnesses: int = 1,
    package_old_dir: str | Path | None = None,
    package_new_dir: str | Path | None = None,
    module_name: str | None = None,
) -> SemanticVerdict:
    """Compare arbitrary Python callables strictly inside a verified OsSandbox (fail-closed)."""
    dom = assumptions or DomainAssumption()
    if _is_docstring_only_diff(src_old, src_new):
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.EQUIVALENT,
            "AST equivalent after stripping docstrings/comments (no runtime __doc__ reference detected).",
            input_origin=InputOrigin.TYPE_ANNOTATION,
        )
    eff_target = func_name.split(".")[-1]
    eff_prof = merge_effect_profiles(analyze_callable_effects(src_old, eff_target), analyze_callable_effects(src_new, eff_target))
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
        fn_o, pos_o, kw_o, opt_o, ann_o, kind_o = _extract_target_sig(src_old, func_name)
        fn_n, pos_n, kw_n, opt_n, ann_n, kind_n = _extract_target_sig(src_new, func_name)
    except (SyntaxError, ValueError) as exc:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 signature extraction failed: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    if pos_o != pos_n or kw_o != kw_n or kind_o != kind_n:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Callable signatures differ: ({kind_o}: {pos_o}, kw={kw_o}) vs ({kind_n}: {pos_n}, kw={kw_n})", input_origin=InputOrigin.UNEXECUTABLE)
    generated = explore_callable_inputs([fn_o, fn_n], pos_n, kw_n, opt_o | opt_n, {**ann_o, **ann_n}, contract_inputs=contract_inputs, observed_inputs=observed_inputs)
    cases = [g.to_case_dict() for g in generated]
    payload = json.dumps({
        "func_name": func_name, "callable_kind": kind_n, "pos_names": pos_n, "kwonly_names": kw_n,
        "module_name": module_name if (package_old_dir and package_new_dir and module_name) else None,
        "max_items": max(4, dom.container_max_len), "isolate_cases": eff_prof.has_state_mutation,
        "repeat_runs": max(1, repeat_runs), "max_witnesses": max(1, max_witnesses), "cases": cases,
    })
    with tempfile.TemporaryDirectory(prefix="tracelens_t2snap_") as snap_dir:
        if package_old_dir and package_new_dir and module_name:
            shutil.copytree(package_old_dir, Path(snap_dir, "pkg_old"), ignore=shutil.ignore_patterns(".git", "__pycache__"))
            shutil.copytree(package_new_dir, Path(snap_dir, "pkg_new"), ignore=shutil.ignore_patterns(".git", "__pycache__"))
        else:
            Path(snap_dir, "mod_old.py").write_text(src_old, encoding="utf-8")
            Path(snap_dir, "mod_new.py").write_text(src_new, encoding="utf-8")
        try:
            res = sb.run_python_script(_TIER2_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=10.0)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Sandbox execution blocked: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    if res.returncode != 0 or not res.stdout.strip():
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 sandbox worker exited rc={res.returncode}.", input_origin=InputOrigin.UNEXECUTABLE)
    return _decode_worker_verdict(src_old, src_new, dom, res.stdout, cases, eff_prof=eff_prof)
