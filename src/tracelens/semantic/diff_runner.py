"""Sandboxed Tier 2 differential callable runner (methods, nondeterminism, multi-witness)."""

from __future__ import annotations

import ast
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Sequence

from tracelens.contracts import DomainAssumption, InputOrigin, ReplayOutcome, SemanticVerdict, VerdictStatus
from tracelens.impact.propagation_compare import format_typed_data
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.semantic.constructor_hydrator import ObjectBlueprint, synthesize_constructor_blueprints
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, EffectKind, FunctionEffectProfile
from tracelens.semantic.effect_scope import analyze_callable_effects, merge_effect_profiles
from tracelens.semantic.engine import format_domain_summary, make_semantic_evidence_id
from tracelens.semantic.input_explorer import (
    explore_call_sequences,
    explore_callable_inputs,
    extract_env_var_probes,
)
from tracelens.semantic.nondeterminism import StabilityClassification, classify_repeated_runs
from tracelens.semantic.state_snapshot import (
    STATE_SNAPSHOT_WORKER_SRC,
    is_outcome_snapshot_incomplete,
    summarize_state_changes,
)

_TIER2_WORKER_HEADER = r"""
import asyncio, contextlib, copy, importlib, inspect, io, itertools, json, math, os, re, struct, sys, warnings
"""

_TIER2_WORKER_BODY = r"""
cfg = json.loads(sys.argv[1])
mod_name = cfg.get('module_name')
old_mod_name = cfg.get('old_module_name') or mod_name

class _TLStrProxy:
    __class__ = str
    def __html__(self):
        return '<b>ok</b>'
    def __repr__(self):
        return '<TLStrProxy>'

def _decode_probe_val(v):
    if isinstance(v, dict) and '__tracelens_proxy__' in v:
        tag = v.get('__tracelens_proxy__')
        if tag == 'str_html':
            return _TLStrProxy()
        if tag == 'float_nan':
            return float('nan')
        if tag == 'float_inf':
            return float('inf')
        if tag == 'float_ninf':
            return float('-inf')
    return v

fname = cfg['func_name']
fname_old = cfg.get('func_name_old') or fname
kind = cfg.get('callable_kind', 'function')
kind_old = cfg.get('callable_kind_old') or kind
max_items = int(cfg.get('max_items', 16))
snap_items = max(64, max_items)
isolate = bool(cfg.get('isolate_cases', False))
repeat_runs = max(1, int(cfg.get('repeat_runs', 3)))
max_witnesses = max(1, int(cfg.get('max_witnesses', 1)))
pos_names, kwonly_names = cfg['pos_names'], cfg['kwonly_names']

def _sys_paths(root_mount, subpaths):
    out = []
    for sp in (subpaths or ['.']):
        clean = str(sp).strip().strip('/')
        p = root_mount if not clean or clean == '.' else f'{root_mount}/{clean}'
        if p not in out:
            out.append(p)
    if root_mount not in out:
        out.append(root_mount)
    return out

def _instantiate_target(mod, target_fn, target_kind, existing_inst=None, blueprint=None):
    if '.' not in target_fn:
        return getattr(mod, target_fn, None), None, None
    cname, mname = target_fn.split('.', 1)
    cls = getattr(mod, cname, None)
    if cls is None:
        return None, None, None
    if target_kind in ('instance_zero_arg', 'property_zero_arg', 'instance_hydrated', 'property_hydrated'):
        if existing_inst is not None:
            inst = existing_inst
        elif blueprint and blueprint.get('factory_name'):
            fn_bp = blueprint['factory_name']
            fm_bp = blueprint.get('factory_module')
            if hasattr(mod, fn_bp):
                fmod = mod
            elif fm_bp:
                fmod = importlib.import_module(fm_bp)
            else:
                fmod = mod
            inst = getattr(fmod, fn_bp)()
        elif blueprint:
            inst = cls(**copy.deepcopy(blueprint.get('init_kwargs') or {}))
        else:
            inst = cls()
        return getattr(inst, mname, None), inst, (mname if target_kind in ('property_zero_arg', 'property_hydrated') else None)
    return getattr(cls, mname, None), None, None

def _invoke_once(mod, target_fn, target_kind, p_names, kw_names, sample, existing_inst=None, blueprint=None, env_overlay=None):
    ob, eb = io.StringIO(), io.StringIO()
    inst = existing_inst
    args_b_snap, args_b_inc = {}, []
    self_b_snap, self_b_inc = {}, []
    glob_b_snap, glob_b_inc = _ss_capture_globals(mod, max_items=snap_items)
    pos_args, kw_args = [], {}
    prev_env = None
    if env_overlay:
        prev_env = {k: os.environ.get(k) for k in env_overlay}
        for ek, ev in env_overlay.items():
            if ev is None:
                os.environ.pop(ek, None)
            else:
                os.environ[ek] = str(ev)
    try:
        with warnings.catch_warnings(record=True) as warn_log:
            warnings.simplefilter('always')
            with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                fn, inst, prop_name = _instantiate_target(mod, target_fn, target_kind, existing_inst=existing_inst, blueprint=blueprint)
                if fn is None and prop_name is None:
                    return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'Callable {target_fn} not found', 'exc': f'AttributeError: Callable {target_fn} not found', 'stdout': ob.getvalue(), 'stderr': eb.getvalue(), 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False, 'state_incomplete_keys': []}
                pos_args = [_decode_probe_val(copy.deepcopy(sample[p])) for p in p_names if p in sample]
                kw_args = {k: _decode_probe_val(copy.deepcopy(sample[k])) for k in kw_names if k in sample}
                tracked_before = {**{p: val for p, val in zip(p_names, pos_args) if p in sample and type(val) in (list, dict, set)}, **{k: val for k, val in kw_args.items() if type(val) in (list, dict, set)}}
                args_b_snap, args_b_inc = _ss_snapshot_mapping(tracked_before, max_items=snap_items)
                self_b_snap, self_b_inc = _ss_snapshot_instance(inst, max_items=snap_items)
                try:
                    if target_kind in ('property_zero_arg', 'property_hydrated'):
                        res = fn
                        if inspect.iscoroutine(res):
                            res = asyncio.run(res)
                    else:
                        res = fn(*pos_args, **kw_args)
                        if inspect.iscoroutine(res):
                            res = asyncio.run(res)
                        elif inspect.isgenerator(res) or (hasattr(res, '__next__') and hasattr(res, '__iter__') and not isinstance(res, io.IOBase)):
                            res = list(itertools.islice(res, max_items))
                    enc = _ss_encode(res, max_items=snap_items)
                    out = {
                        'ok': True,
                        'serializable': enc['serializable'],
                        'reason': enc.get('reason', ''),
                        'value_type': enc.get('value_type', type(res).__qualname__),
                        'data': enc.get('data'),
                        'repr': repr(res) if enc['serializable'] else None,
                        'type': type(res).__name__,
                        'stdout': ob.getvalue(),
                        'stderr': eb.getvalue(),
                    }
                except BaseException as exc:
                    et, em = type(exc).__qualname__, str(exc)
                    out = {'ok': False, 'exc_type': et, 'exc_msg': em, 'exc': f'{et}: {em}', 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
            tracked_after = {**{p: val for p, val in zip(p_names, pos_args) if p in sample and type(val) in (list, dict, set)}, **{k: val for k, val in kw_args.items() if type(val) in (list, dict, set)}}
            args_a_snap, args_a_inc = _ss_snapshot_mapping(tracked_after, max_items=snap_items)
            self_a_snap, self_a_inc = _ss_snapshot_instance(inst, max_items=snap_items)
            glob_a_snap, glob_a_inc = _ss_capture_globals(mod, max_items=snap_items)
            mut_args, inc_arg_k = _ss_diff_maps(args_b_snap, args_a_snap, args_b_inc, args_a_inc)
            self_diff, inc_self_k = _ss_diff_maps(self_b_snap, self_a_snap, self_b_inc, self_a_inc)
            glob_diff, inc_glob_k = _ss_diff_maps(glob_b_snap, glob_a_snap, glob_b_inc, glob_a_inc)
            inc_keys = sorted(set(inc_arg_k) | set(inc_self_k) | set(inc_glob_k))
            out['warnings'] = [[getattr(w.category, '__name__', 'Warning'), str(w.message)] for w in warn_log]
            out['mutated_args'] = mut_args
            out['self_state_diff'] = self_diff
            out['global_state_diff'] = glob_diff
            out['state_incomplete'] = bool(inc_keys) or (bool(out.get('ok')) and not out.get('serializable'))
            out['state_incomplete_keys'] = inc_keys
            return out
    except BaseException as outer_exc:
        et, em = type(outer_exc).__qualname__, str(outer_exc)
        return {'ok': False, 'exc_type': et, 'exc_msg': em, 'exc': f'{et}: {em}', 'stdout': ob.getvalue(), 'stderr': eb.getvalue(), 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False, 'state_incomplete_keys': []}
    finally:
        if prev_env is not None:
            for pk, pv in prev_env.items():
                if pv is None:
                    os.environ.pop(pk, None)
                else:
                    os.environ[pk] = pv

def _invoke_sequence_once(mod, target_fn, target_kind, p_names, kw_names, steps, blueprint=None):
    try:
        _, shared_inst, _ = _instantiate_target(mod, target_fn, target_kind, blueprint=blueprint)
    except BaseException as exc:
        et, em = type(exc).__qualname__, str(exc)
        return {'ok': False, 'exc_type': et, 'exc_msg': em, 'exc': f'{et}: {em}', 'stdout': '', 'stderr': '', 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False, 'state_incomplete_keys': []}
    step_outs = []
    for st in steps:
        step_outs.append(_invoke_once(mod, target_fn, target_kind, p_names, kw_names, st, existing_inst=shared_inst, blueprint=blueprint))
    last = dict(step_outs[-1])
    if len(step_outs) > 1:
        last['step1_ok'] = step_outs[0].get('ok')
        last['step1_exc'] = step_outs[0].get('exc')
    return last

def _comparable_channels_differ(r1, r2, reason=''):
    if bool(r1.get('ok')) != bool(r2.get('ok')):
        return True, True
    if not r1.get('ok'):
        em1 = '' if ('cross_type_probe:' in reason and r1.get('exc_type') == 'TypeError') else r1.get('exc_msg', '')
        em2 = '' if ('cross_type_probe:' in reason and r2.get('exc_type') == 'TypeError') else r2.get('exc_msg', '')
        diff = (r1.get('exc_type'), em1, r1.get('stdout'), r1.get('stderr'), r1.get('warnings'), r1.get('mutated_args'), r1.get('self_state_diff'), r1.get('global_state_diff')) != (r2.get('exc_type'), em2, r2.get('stdout'), r2.get('stderr'), r2.get('warnings'), r2.get('mutated_args'), r2.get('self_state_diff'), r2.get('global_state_diff'))
        return True, diff
    non_ret_diff = (r1.get('stdout'), r1.get('stderr'), r1.get('warnings'), r1.get('mutated_args'), r1.get('self_state_diff'), r1.get('global_state_diff')) != (r2.get('stdout'), r2.get('stderr'), r2.get('warnings'), r2.get('mutated_args'), r2.get('self_state_diff'), r2.get('global_state_diff'))
    if non_ret_diff:
        return True, True
    if not (r1.get('serializable') and r2.get('serializable')):
        return False, False
    ret_diff = json.dumps(r1.get('data'), sort_keys=True) != json.dumps(r2.get('data'), sort_keys=True)
    return True, ret_diff

def _key(r, reason=''):
    if not r['ok']:
        exc_msg = '' if ('cross_type_probe:' in reason and r['exc_type'] == 'TypeError') else r['exc_msg']
        return json.dumps([False, r['exc_type'], exc_msg, r['stdout'], r['stderr'], r.get('warnings', []), r.get('mutated_args', {}), r.get('self_state_diff', {}), r.get('global_state_diff', {})], sort_keys=True)
    vtok = r.get('data') if r.get('serializable') else ['unserializable', r.get('value_type', 'object')]
    return json.dumps([True, r.get('serializable', True), vtok, r['stdout'], r['stderr'], r.get('warnings', []), r.get('mutated_args', {}), r.get('self_state_diff', {}), r.get('global_state_diff', {})], sort_keys=True)

def _fork_eval_one(fn):
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            payload = fn()
        except BaseException as exc:
            payload = {'_side_error': f'{type(exc).__name__}: {exc}'}
        os.write(w_fd, json.dumps(payload, default=repr).encode('utf-8'))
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
    raw = b''.join(chunks).decode('utf-8', 'replace')
    return json.loads(raw) if raw.strip() else {'_side_error': 'Worker child exited without output'}

def _unpack_pair(pair):
    if '_side_error' in pair:
        msg = pair['_side_error']
        err = {'ok': False, 'exc_type': 'WorkerError', 'exc_msg': msg, 'exc': msg, 'stdout': '', 'stderr': '', 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False, 'state_incomplete_keys': []}
        return err, dict(err)
    return pair['r1'], pair['r2']

def _eval_pkg_side(root_mount, subpaths, target_mod, target_fn, target_kind, cases, seq_cases, bp=None, env_cases=()):
    def _do_side():
        for sp in reversed(_sys_paths(root_mount, subpaths)):
            sys.path.insert(0, sp)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod = importlib.import_module(target_mod)
        except BaseException as imp_exc:
            return {'error': f'Module import failed in isolated snapshot: {type(imp_exc).__name__}: {imp_exc}'}
        side_runs = []
        for item in cases:
            inputs = item['inputs']
            if not isolate:
                runs = [_invoke_once(mod, target_fn, target_kind, pos_names, kwonly_names, inputs, blueprint=bp) for _ in range(repeat_runs)]
            else:
                runs = [_fork_eval_one(lambda inp=inputs: _invoke_once(mod, target_fn, target_kind, pos_names, kwonly_names, inp, blueprint=bp)) for _ in range(repeat_runs)]
            side_runs.append(runs)
        env_runs = []
        for ec in env_cases:
            inputs, ov = ec['inputs'], ec['env']
            runs = [_fork_eval_one(lambda inp=inputs, eov=ov: _invoke_once(mod, target_fn, target_kind, pos_names, kwonly_names, inp, blueprint=bp, env_overlay=eov)) for _ in range(repeat_runs)]
            env_runs.append(runs)
        seq_runs = []
        for sc in seq_cases:
            steps = sc['steps']
            runs = [_fork_eval_one(lambda sts=steps: _invoke_sequence_once(mod, target_fn, target_kind, pos_names, kwonly_names, sts, blueprint=bp)) for _ in range(repeat_runs)]
            seq_runs.append(runs)
        return {'runs': side_runs, 'seq_runs': seq_runs, 'env_runs': env_runs}
    res = _fork_eval_one(_do_side)
    if res.get('_side_error'):
        return {'error': res['_side_error']}
    return res

seq_cases = list(cfg.get('sequence_cases') or ())
env_cases = list(cfg.get('env_cases') or ())
bp_old = cfg.get('blueprint_old')
bp_new = cfg.get('blueprint_new')
old_all_runs, new_all_runs = [], []
old_seq_runs, new_seq_runs = [], []
old_env_runs, new_env_runs = [], []
if mod_name:
    res_old = _eval_pkg_side('/sandbox/snap/pkg_old', cfg.get('old_subpaths'), old_mod_name, fname_old, kind_old, cfg['cases'], seq_cases, bp=bp_old, env_cases=env_cases)
    if res_old.get('error'):
        print('__TRACELENS_RESULT__' + json.dumps({'error': res_old['error']}))
        sys.exit(0)
    res_new = _eval_pkg_side('/sandbox/snap/pkg_new', cfg.get('new_subpaths'), mod_name, fname, kind, cfg['cases'], seq_cases, bp=bp_new, env_cases=env_cases)
    if res_new.get('error'):
        print('__TRACELENS_RESULT__' + json.dumps({'error': res_new['error']}))
        sys.exit(0)
    old_all_runs, new_all_runs = res_old['runs'], res_new['runs']
    old_seq_runs, new_seq_runs = res_old['seq_runs'], res_new['seq_runs']
    old_env_runs, new_env_runs = res_old['env_runs'], res_new['env_runs']
else:
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            sys.path.insert(0, '/sandbox/snap')
            import mod_old, mod_new
    except BaseException as imp_exc:
        print('__TRACELENS_RESULT__' + json.dumps({'error': f'Module import failed in isolated snapshot: {type(imp_exc).__name__}: {imp_exc}'}))
        sys.exit(0)
    for item in cfg['cases']:
        inputs = item['inputs']
        if not isolate:
            old_all_runs.append([_invoke_once(mod_old, fname_old, kind_old, pos_names, kwonly_names, inputs, blueprint=bp_old) for _ in range(repeat_runs)])
            new_all_runs.append([_invoke_once(mod_new, fname, kind, pos_names, kwonly_names, inputs, blueprint=bp_new) for _ in range(repeat_runs)])
        else:
            o_rs, n_rs = [], []
            for _ in range(repeat_runs):
                pair = _fork_eval_one(lambda inp=inputs: {'r1': _invoke_once(mod_old, fname_old, kind_old, pos_names, kwonly_names, inp, blueprint=bp_old), 'r2': _invoke_once(mod_new, fname, kind, pos_names, kwonly_names, inp, blueprint=bp_new)})
                r1, r2 = _unpack_pair(pair)
                o_rs.append(r1)
                n_rs.append(r2)
            old_all_runs.append(o_rs)
            new_all_runs.append(n_rs)
    for ec in env_cases:
        inputs, ov = ec['inputs'], ec['env']
        o_rs, n_rs = [], []
        for _ in range(repeat_runs):
            pair = _fork_eval_one(lambda inp=inputs, eov=ov: {'r1': _invoke_once(mod_old, fname_old, kind_old, pos_names, kwonly_names, inp, blueprint=bp_old, env_overlay=eov), 'r2': _invoke_once(mod_new, fname, kind, pos_names, kwonly_names, inp, blueprint=bp_new, env_overlay=eov)})
            r1, r2 = _unpack_pair(pair)
            o_rs.append(r1)
            n_rs.append(r2)
        old_env_runs.append(o_rs)
        new_env_runs.append(n_rs)
    for sc in seq_cases:
        steps = sc['steps']
        o_rs, n_rs = [], []
        for _ in range(repeat_runs):
            pair = _fork_eval_one(lambda sts=steps: {'r1': _invoke_sequence_once(mod_old, fname_old, kind_old, pos_names, kwonly_names, sts, blueprint=bp_old), 'r2': _invoke_sequence_once(mod_new, fname, kind, pos_names, kwonly_names, sts, blueprint=bp_new)})
            r1, r2 = _unpack_pair(pair)
            o_rs.append(r1)
            n_rs.append(r2)
        old_seq_runs.append(o_rs)
        new_seq_runs.append(n_rs)

checked_origins, checked_reasons, witnesses, nondet_cases, uncomparable_cases, seen_sigs = [], [], [], [], [], set()
all_eval_items = [
    *((item, o_runs, n_runs) for item, o_runs, n_runs in zip(cfg['cases'], old_all_runs, new_all_runs)),
    *(({'inputs': ec['inputs'], 'origin': ec['origin'], 'selection_reason': ec['selection_reason']}, o_runs, n_runs)
      for ec, o_runs, n_runs in zip(env_cases, old_env_runs, new_env_runs)),
    *(({'inputs': {'__sequence__': sc['steps']}, 'origin': sc['origin'], 'selection_reason': sc['selection_reason']}, o_runs, n_runs)
      for sc, o_runs, n_runs in zip(seq_cases, old_seq_runs, new_seq_runs)),
]
for item, old_runs, new_runs in all_eval_items:
    checked_origins.append(item.get('origin', 'statistically_inferred'))
    checked_reasons.append(item.get('selection_reason', 'unknown'))
    reason_str = str(item.get('selection_reason', ''))
    ok_keys, nk_keys = [_key(x, reason_str) for x in old_runs], [_key(x, reason_str) for x in new_runs]
    if len(set(ok_keys)) > 1 or len(set(nk_keys)) > 1:
        nondet_cases.append({'case': item, 'old_runs': old_runs, 'new_runs': new_runs})
        continue
    comparable, diverged = _comparable_channels_differ(old_runs[0], new_runs[0], reason_str)
    if not comparable:
        uncomparable_cases.append({'case': item, 'old': old_runs[0], 'new': new_runs[0]})
        continue
    if diverged:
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
    'uncomparable_cases': uncomparable_cases,
    'checked': len(checked_origins),
    'checked_origins': checked_origins,
    'checked_reasons': checked_reasons,
    'repeat_runs': repeat_runs,
}, default=repr))
"""

_TIER2_WORKER_SCRIPT = f"{_TIER2_WORKER_HEADER}\n{STATE_SNAPSHOT_WORKER_SRC}\n{_TIER2_WORKER_BODY}"


def _decorator_names(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
    return names


def _collect_pkg_classes(pkg_dir: str | Path | None) -> dict[str, tuple[ast.ClassDef, ast.Module]]:
    if not pkg_dir:
        return {}
    out: dict[str, tuple[ast.ClassDef, ast.Module]] = {}
    root = Path(pkg_dir)
    for pyf in sorted(root.rglob("*.py"))[:300]:
        try:
            mod = ast.parse(pyf.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in mod.body:
            if isinstance(node, ast.ClassDef) and node.name not in out:
                out[node.name] = (node, mod)
    return out


def _supports_zero_arg_instance(
    cls_node: ast.ClassDef, mod: ast.Module | None = None, _seen: set[str] | None = None,
    pkg_classes: dict[str, tuple[ast.ClassDef, ast.Module]] | None = None,
) -> tuple[bool, str]:
    seen = set(_seen or ())
    if cls_node.name in seen:
        return False, f"Class '{cls_node.name}' has cyclic inheritance."
    seen.add(cls_node.name)
    local_classes = {n.name: n for n in mod.body if isinstance(n, ast.ClassDef)} if mod is not None else {}
    for b in cls_node.bases:
        bname = b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else None)
        if bname == "object":
            continue
        if bname and bname in local_classes:
            ok_b, msg_b = _supports_zero_arg_instance(local_classes[bname], mod, seen, pkg_classes=pkg_classes)
            if not ok_b:
                return False, msg_b
            continue
        if bname and pkg_classes and bname in pkg_classes:
            p_cls, p_mod = pkg_classes[bname]
            ok_b, msg_b = _supports_zero_arg_instance(p_cls, p_mod, seen, pkg_classes=pkg_classes)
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


def _find_target_node(
    mod: ast.Module, func_name: str, *, pkg_classes: dict[str, tuple[ast.ClassDef, ast.Module]] | None = None,
    allow_constructor_hydration: bool = False,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]:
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
                        ok, msg = _supports_zero_arg_instance(node, mod, pkg_classes=pkg_classes)
                        if ok:
                            return item, "property_zero_arg"
                        if allow_constructor_hydration:
                            return item, "property_hydrated"
                        raise ValueError(msg)
                    ok, msg = _supports_zero_arg_instance(node, mod, pkg_classes=pkg_classes)
                    if ok:
                        return item, "instance_zero_arg"
                    if allow_constructor_hydration:
                        return item, "instance_hydrated"
                    raise ValueError(msg)
    raise ValueError(f"Method '{func_name}' not found")


def _extract_target_sig(
    src: str, func_name: str, *, pkg_classes: dict[str, tuple[ast.ClassDef, ast.Module]] | None = None,
    allow_constructor_hydration: bool = False,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef, list[str], list[str], set[str], dict[str, str], str]:
    mod = ast.parse(src)
    fn_node, kind = _find_target_node(mod, func_name, pkg_classes=pkg_classes, allow_constructor_hydration=allow_constructor_hydration)
    pos = [a.arg for a in fn_node.args.posonlyargs + fn_node.args.args]
    drop_first = kind in ("classmethod", "instance_zero_arg", "property_zero_arg", "instance_hydrated", "property_hydrated") and bool(pos)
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
    uncomparable_cases = list(out.get("uncomparable_cases") or ())

    def _side_display(side: dict[str, Any]) -> str | None:
        base: str | None
        if not side.get("ok"):
            base = side.get("exc")
        elif side.get("serializable") is False:
            base = f"<unserialisable:{side.get('value_type', 'object')}>"
        elif "data" in side:
            base = format_typed_data(side.get("data"))
        else:
            base = side.get("repr")
        state_bits = summarize_state_changes(side)
        if state_bits:
            prefix = base if base is not None else "None"
            return f"{prefix} [{'; '.join(state_bits)}]"
        return base

    if witnesses:
        w0 = witnesses[0]
        case = w0["case"]
        witness, origin = dict(case["inputs"]), InputOrigin(case["origin"])
        obs = classify_repeated_runs(list(w0.get("old_runs") or ()), list(w0.get("new_runs") or ()))
        old_disp = _side_display(w0["old"])
        new_disp = _side_display(w0["new"])
        ro = ReplayOutcome(
            inputs=witness, old_value_repr=old_disp, new_value_repr=new_disp,
            old_exception=w0["old"].get("exc"), new_exception=w0["new"].get("exc"), diverged=True,
        )
        extra = tuple(
            {"inputs": dict(w["case"]["inputs"]), "origin": w["case"]["origin"], "selection_reason": w["case"].get("selection_reason"),
             "old_repr": _side_display(w["old"]), "new_repr": _side_display(w["new"]), "old_exc": w["old"].get("exc"), "new_exc": w["new"].get("exc")}
            for w in witnesses[1:]
        )
        sel_reason = str(case.get("selection_reason") or origin.value)
        nondet_note = f" ({len(nondet_cases)} other input(s) exhibited nondeterminism.)" if nondet_cases else ""
        dyn_note = (
            f" Unresolved dynamic introspection ({eff_prof.format_chains({EffectKind.UNRESOLVED_DYNAMIC})}) executed inside isolated sandbox."
            if (eff_prof and eff_prof.has_unresolved_dynamic)
            else ""
        )
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.DIFFERENT,
            f"Sandboxed Tier 2 differential replay diverged ({origin.value}; {sel_reason}; {repeat_runs}x consistent).{nondet_note}{dyn_note}",
            input_origin=origin, witness=witness, replay=ro, nondeterminism=obs.to_dict(), additional_witnesses=extra,
        )
    if nondet_cases:
        return _decode_nondet_verdict(src_old, src_new, dom, nondet_cases, checked, origins_str, reasons_str or "none", fallback_orig)
    notes = [
        f"No divergence observed across {checked} executed sandboxed inputs ({repeat_runs}x repeat runs; "
        f"origins: {origins_str}; reasons: {reasons_str or 'none'}); bounded sampling cannot prove equivalence or determinism."
    ]
    if uncomparable_cases or any(is_outcome_snapshot_incomplete(u.get("old", {})) or is_outcome_snapshot_incomplete(u.get("new", {})) for u in uncomparable_cases):
        notes.append(f"{len(uncomparable_cases)} input(s) produced unserialisable/cyclic/incomplete snapshots; equivalence cannot be claimed.")
    if eff_prof and eff_prof.has_state_mutation:
        notes.append(f"Global/nonlocal state mutations detected ({eff_prof.format_chains({EffectKind.GLOBAL_MUTATION})}).")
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


def _compatible_shared_params(
    pos_o: list[str], kw_o: list[str], opt_o: set[str], kind_o: str,
    pos_n: list[str], kw_n: list[str], opt_n: set[str], kind_n: str,
) -> tuple[list[str], list[str], set[str]] | None:
    if kind_o != kind_n:
        return None
    if pos_o == pos_n and kw_o == kw_n:
        return pos_n, kw_n, opt_o | opt_n
    min_pos = min(len(pos_o), len(pos_n))
    if pos_o[:min_pos] != pos_n[:min_pos]:
        return None
    for extra in pos_o[min_pos:]:
        if extra not in opt_o:
            return None
    for extra in pos_n[min_pos:]:
        if extra not in opt_n:
            return None
    shared_kw = [k for k in kw_n if k in kw_o]
    for k in kw_o:
        if k not in shared_kw and k not in opt_o:
            return None
    for k in kw_n:
        if k not in shared_kw and k not in opt_n:
            return None
    return pos_n[:min_pos], shared_kw, {p for p in (opt_o & opt_n) if p in pos_n[:min_pos] or p in shared_kw}


def _detect_subpaths(pkg_dir: str | Path, explicit: Sequence[str] = ()) -> list[str]:
    if explicit:
        return [str(s) for s in explicit]
    p = Path(pkg_dir)
    return ["src", "."] if (p / "src").is_dir() else ["."]


def compare_callables_sandboxed(
    src_old: str, src_new: str, *, func_name: str, assumptions: DomainAssumption | None = None,
    sandbox: OsSandbox | None = None, contract_inputs: list[dict[str, Any]] | None = None,
    observed_inputs: list[dict[str, Any]] | None = None,
    repeat_runs: int = 3, max_witnesses: int = 1,
    package_old_dir: str | Path | None = None,
    package_new_dir: str | Path | None = None,
    module_name: str | None = None,
    func_name_old: str | None = None,
    old_module_name: str | None = None,
    old_subpaths: Sequence[str] = (),
    new_subpaths: Sequence[str] = (),
    allow_constructor_hydration: bool = False,
    repo_sources: dict[str, str] | None = None,
    max_cases: int = 64,
    timeout_s: float = 10.0,
) -> SemanticVerdict:
    """Compare arbitrary Python callables strictly inside a verified OsSandbox (fail-closed)."""
    dom = assumptions or DomainAssumption()
    if _is_docstring_only_diff(src_old, src_new):
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.EQUIVALENT,
            "AST equivalent after stripping docstrings/comments (no runtime __doc__ reference detected).",
            input_origin=InputOrigin.TYPE_ANNOTATION,
        )
    target_old_fn = func_name_old or func_name
    eff_target_old = target_old_fn.split(".")[-1]
    eff_target_new = func_name.split(".")[-1]
    eff_prof = merge_effect_profiles(
        analyze_callable_effects(src_old, eff_target_old),
        analyze_callable_effects(src_new, eff_target_new),
    )
    if eff_prof.has_blocking_sinks:
        return _mk_tier2_verdict(
            src_old, src_new, dom, VerdictStatus.UNSUPPORTED,
            f"External/import/dynamic side-effect sinks detected ({eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))}); skipped Tier 2 execution.",
            input_origin=InputOrigin.UNEXECUTABLE,
        )
    sb = sandbox or OsSandbox()
    if not sb.is_available():
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, "OS-level sandbox unavailable; arbitrary Tier 2 execution disabled.", input_origin=InputOrigin.UNEXECUTABLE)
    pkg_cls_old = _collect_pkg_classes(package_old_dir)
    pkg_cls_new = _collect_pkg_classes(package_new_dir)
    try:
        fn_o, pos_o, kw_o, opt_o, ann_o, kind_o = _extract_target_sig(src_old, target_old_fn, pkg_classes=pkg_cls_old or None, allow_constructor_hydration=allow_constructor_hydration)
        fn_n, pos_n, kw_n, opt_n, ann_n, kind_n = _extract_target_sig(src_new, func_name, pkg_classes=pkg_cls_new or None, allow_constructor_hydration=allow_constructor_hydration)
    except (SyntaxError, ValueError) as exc:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 signature extraction failed: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    compat = _compatible_shared_params(pos_o, kw_o, opt_o, kind_o, pos_n, kw_n, opt_n, kind_n)
    if compat is None:
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Callable signatures differ: ({kind_o}: {pos_o}, kw={kw_o}) vs ({kind_n}: {pos_n}, kw={kw_n})", input_origin=InputOrigin.UNEXECUTABLE)
    bp_old: ObjectBlueprint | None = None
    bp_new: ObjectBlueprint | None = None
    bp_note = ""
    if kind_o in ("instance_hydrated", "property_hydrated") or kind_n in ("instance_hydrated", "property_hydrated"):
        cname_o = target_old_fn.split(".", 1)[0]
        cname_n = func_name.split(".", 1)[0]
        bps_o, r_o = synthesize_constructor_blueprints(cname_o, old_module_name or module_name or "mod_old", src_old, repo_sources=repo_sources)
        bps_n, r_n = synthesize_constructor_blueprints(cname_n, module_name or "mod_new", src_new, repo_sources=repo_sources)
        if not bps_o or not bps_n:
            return _mk_tier2_verdict(
                src_old, src_new, dom, VerdictStatus.UNSUPPORTED,
                f"Class constructor hydration unavailable ({r_o or r_n}); receiver invariants unestablished.",
                input_origin=InputOrigin.UNEXECUTABLE,
            )
        bp_old, bp_new = bps_o[0], bps_n[0]
        bp_note = (
            f" Constructor provenance: {bp_new.provenance}"
            + (" (class invariants not proven)" if bp_new.provenance == "inferred_init_blueprint" and bp_new.init_kwargs else "")
            + "."
        )
    shared_pos, shared_kw, shared_opt = compat
    generated = explore_callable_inputs(
        [fn_o, fn_n], shared_pos, shared_kw, shared_opt, {**ann_o, **ann_n},
        contract_inputs=contract_inputs, observed_inputs=observed_inputs,
        repo_sources=repo_sources, target_short=eff_target_new, max_cases=max(1, int(max_cases)),
    )
    cases = [g.to_case_dict() for g in generated]
    seq_cases = explore_call_sequences(generated, [fn_o, fn_n], is_method=("." in func_name))
    env_profiles = extract_env_var_probes([fn_o, fn_n])
    env_cases = [
        {
            "inputs": dict(cases[0]["inputs"]) if cases else {},
            "env": eov,
            "origin": InputOrigin.STATISTICALLY_INFERRED.value,
            "selection_reason": f"env_probe:{sorted(eov.keys())}" if eov else "env_probe:unset",
        }
        for eov in env_profiles
    ]
    has_pkg = bool(package_old_dir and package_new_dir and module_name)
    payload = json.dumps({
        "func_name": func_name, "func_name_old": target_old_fn,
        "callable_kind": kind_n, "callable_kind_old": kind_o,
        "pos_names": shared_pos, "kwonly_names": shared_kw,
        "module_name": module_name if has_pkg else None,
        "old_module_name": (old_module_name or module_name) if has_pkg else None,
        "old_subpaths": _detect_subpaths(package_old_dir, old_subpaths) if has_pkg and package_old_dir else ["."],
        "new_subpaths": _detect_subpaths(package_new_dir, new_subpaths) if has_pkg and package_new_dir else ["."],
        "max_items": max(4, dom.container_max_len), "isolate_cases": eff_prof.has_state_mutation or bool(seq_cases),
        "repeat_runs": max(1, repeat_runs), "max_witnesses": max(1, max_witnesses), "cases": cases,
        "sequence_cases": seq_cases, "env_cases": env_cases,
        "blueprint_old": bp_old.to_payload() if bp_old else None,
        "blueprint_new": bp_new.to_payload() if bp_new else None,
    })
    with tempfile.TemporaryDirectory(prefix="tracelens_t2snap_") as snap_dir:
        if has_pkg and package_old_dir and package_new_dir:
            shutil.copytree(package_old_dir, Path(snap_dir, "pkg_old"), symlinks=False, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            shutil.copytree(package_new_dir, Path(snap_dir, "pkg_new"), symlinks=False, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        else:
            Path(snap_dir, "mod_old.py").write_text(src_old, encoding="utf-8")
            Path(snap_dir, "mod_new.py").write_text(src_new, encoding="utf-8")
        try:
            res = sb.run_python_script(_TIER2_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=max(1.0, float(timeout_s)))
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Sandbox execution blocked: {exc}", input_origin=InputOrigin.UNEXECUTABLE)
    if res.returncode != 0 or not res.stdout.strip():
        return _mk_tier2_verdict(src_old, src_new, dom, VerdictStatus.UNSUPPORTED, f"Tier 2 sandbox worker exited rc={res.returncode}.", input_origin=InputOrigin.UNEXECUTABLE)
    verdict = _decode_worker_verdict(src_old, src_new, dom, res.stdout, cases, eff_prof=eff_prof)
    if bp_note:
        return SemanticVerdict(
            expr_old=verdict.expr_old, expr_new=verdict.expr_new, status=verdict.status,
            reason=f"{verdict.reason}{bp_note}", assumptions=verdict.assumptions,
            solver_backend=verdict.solver_backend, solver_candidate=verdict.solver_candidate,
            verified_witness=verdict.verified_witness, replay_outcome=verdict.replay_outcome,
            domain_summary=verdict.domain_summary, exceptions_modelled=verdict.exceptions_modelled,
            evidence_id=verdict.evidence_id, input_origin=verdict.input_origin,
            analysis_tier=verdict.analysis_tier, nondeterminism=verdict.nondeterminism,
            additional_witnesses=verdict.additional_witnesses,
        )
    return verdict
