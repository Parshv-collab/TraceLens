"""Independent sandboxed verification of generated minimal reproducers (Stage 4 Batch 4C)."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.semantic.state_snapshot import STATE_SNAPSHOT_WORKER_SRC
from tracelens.source.git_scope import get_file_at_revision
from tracelens.source.snapshot_stager import mod_name_from_rel, stage_package_snapshot_pair

_REPRO_HEADER = r"""
import asyncio, contextlib, copy, importlib, inspect, io, itertools, json, math, os, re, struct, sys, warnings
"""

_REPRO_BODY = r"""
cfg = json.loads(sys.argv[1])
full_name = cfg['func_name']
witness = cfg['witness']
mod_name = cfg.get('module_name')
old_mod_name = cfg.get('old_module_name') or mod_name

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

def _decode_val(v):
    if isinstance(v, dict) and '__tracelens_proxy__' in v:
        tag = v.get('__tracelens_proxy__')
        if tag == 'float_nan':
            return float('nan')
        if tag == 'float_inf':
            return float('inf')
        if tag == 'float_ninf':
            return float('-inf')
    return v

def _build_bp_instance(mod, cls, bp):
    if bp and bp.get('factory_name'):
        fn_bp = bp['factory_name']
        fmod = mod if hasattr(mod, fn_bp) else (importlib.import_module(bp['factory_module']) if bp.get('factory_module') else mod)
        return getattr(fmod, fn_bp)()
    if bp:
        return cls(**copy.deepcopy(bp.get('init_kwargs') or {}))
    return cls()

def _run_one_step(mod, step_inp, existing_obj=None, bp=None):
    ob, eb = io.StringIO(), io.StringIO()
    obj = existing_obj
    args_b_snap, args_b_inc = {}, []
    self_b_snap, self_b_inc = {}, []
    glob_b_snap, glob_b_inc = _ss_capture_globals(mod, max_items=64)
    call_kw = {}
    try:
        with warnings.catch_warnings(record=True) as wlog:
            warnings.simplefilter('always')
            call_kw = {k: _decode_val(copy.deepcopy(v)) for k, v in step_inp.items() if not k.startswith('self__')}
            mut_b = {k: v for k, v in call_kw.items() if type(v) in (list, dict, set)}
            args_b_snap, args_b_inc = _ss_snapshot_mapping(mut_b, max_items=64)
            try:
                if '.' in full_name:
                    cname, mname = full_name.split('.', 1)
                    cls = getattr(mod, cname, None)
                    if cls is None:
                        return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': '', 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False}, obj
                    desc = inspect.getattr_static(cls, mname, None)
                    if mname == '__init__':
                        with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                            obj = cls(**call_kw)
                        res = None
                    elif isinstance(desc, (classmethod, staticmethod)):
                        fn = getattr(cls, mname)
                        with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                            res = fn(**call_kw)
                    else:
                        if obj is None:
                            obj = _build_bp_instance(mod, cls, bp)
                            for k, v in step_inp.items():
                                if k.startswith('self__') and k[6:].isidentifier():
                                    setattr(obj, k[6:], _decode_val(copy.deepcopy(v)))
                        self_b_snap, self_b_inc = _ss_snapshot_instance(obj, max_items=64)
                        if isinstance(desc, property):
                            with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                                res = getattr(obj, mname)
                        else:
                            fn = getattr(obj, mname, None)
                            if fn is None:
                                return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': '', 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False}, obj
                            with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                                res = fn(**call_kw)
                else:
                    fn = getattr(mod, full_name, None)
                    if fn is None:
                        return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': '', 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False}, obj
                    with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                        res = fn(**call_kw)
                if inspect.iscoroutine(res):
                    res = asyncio.run(res)
                elif inspect.isgenerator(res) or (hasattr(res, '__next__') and hasattr(res, '__iter__') and not isinstance(res, io.IOBase)):
                    res = list(itertools.islice(res, 16))
                enc = _ss_encode(res, max_items=64)
                out = {
                    'ok': True, 'serializable': enc['serializable'], 'data': enc.get('data'),
                    'value_type': enc.get('value_type', type(res).__qualname__),
                    'repr': repr(res) if enc['serializable'] else None,
                    'stdout': ob.getvalue(), 'stderr': eb.getvalue(),
                }
            except BaseException as exc:
                out = {'ok': False, 'exc_type': type(exc).__qualname__, 'exc_msg': str(exc), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
            mut_a = {k: v for k, v in call_kw.items() if type(v) in (list, dict, set)}
            args_a_snap, args_a_inc = _ss_snapshot_mapping(mut_a, max_items=64)
            self_a_snap, self_a_inc = _ss_snapshot_instance(obj, max_items=64)
            glob_a_snap, glob_a_inc = _ss_capture_globals(mod, max_items=64)
            mut_args, inc_arg_k = _ss_diff_maps(args_b_snap, args_a_snap, args_b_inc, args_a_inc)
            self_diff, inc_self_k = _ss_diff_maps(self_b_snap, self_a_snap, self_b_inc, self_a_inc)
            glob_diff, inc_glob_k = _ss_diff_maps(glob_b_snap, glob_a_snap, glob_b_inc, glob_a_inc)
            out['warnings'] = [[getattr(w.category, '__name__', 'Warning'), str(w.message)] for w in wlog]
            out['mutated_args'] = mut_args
            out['self_state_diff'] = self_diff
            out['global_state_diff'] = glob_diff
            out['state_incomplete'] = bool(inc_arg_k or inc_self_k or inc_glob_k) or (bool(out.get('ok')) and not out.get('serializable'))
            return out, obj
    except BaseException as exc:
        return {'ok': False, 'exc_type': type(exc).__qualname__, 'exc_msg': str(exc), 'stdout': ob.getvalue(), 'stderr': eb.getvalue(), 'warnings': [], 'mutated_args': {}, 'self_state_diff': {}, 'global_state_diff': {}, 'state_incomplete': False}, obj

def _call_mod(mod, bp=None):
    if isinstance(witness, dict) and isinstance(witness.get('__sequence__'), list):
        steps = witness['__sequence__']
        obj = None
        last = None
        for st in steps:
            last, obj = _run_one_step(mod, st, existing_obj=obj, bp=bp)
        return last
    res, _ = _run_one_step(mod, witness, existing_obj=None, bp=bp)
    return res

def _fork_side(root_mount, subpaths, target_mod, bp=None):
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            for sp in reversed(_sys_paths(root_mount, subpaths)):
                sys.path.insert(0, sp)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod = importlib.import_module(target_mod)
            out = _call_mod(mod, bp=bp)
        except BaseException as imp_exc:
            out = {'_import_error': f'Import failed: {type(imp_exc).__name__}: {imp_exc}'}
        os.write(w_fd, json.dumps(out, default=repr).encode('utf-8'))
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
    return json.loads(raw) if raw.strip() else {'_import_error': 'Worker child produced empty output'}

def _key(r):
    if not r['ok']:
        return json.dumps([False, r['exc_type'], r['exc_msg'], r['stdout'], r['stderr'], r.get('warnings', []), r.get('mutated_args', {}), r.get('self_state_diff', {}), r.get('global_state_diff', {})], sort_keys=True)
    vtok = r.get('data') if r.get('serializable') else ['unserializable', r.get('value_type', 'object')]
    return json.dumps([True, r.get('serializable', True), vtok, r['stdout'], r['stderr'], r.get('warnings', []), r.get('mutated_args', {}), r.get('self_state_diff', {}), r.get('global_state_diff', {})], sort_keys=True)

bp_old = cfg.get('blueprint_old')
bp_new = cfg.get('blueprint_new')
if mod_name:
    r_old = _fork_side('/sandbox/snap/pkg_old', cfg.get('old_subpaths'), old_mod_name, bp=bp_old)
    if r_old.get('_import_error'):
        print(json.dumps({'executed': False, 'error': r_old['_import_error']}))
        sys.exit(0)
    r_new = _fork_side('/sandbox/snap/pkg_new', cfg.get('new_subpaths'), mod_name, bp=bp_new)
    if r_new.get('_import_error'):
        print(json.dumps({'executed': False, 'error': r_new['_import_error']}))
        sys.exit(0)
else:
    sys.path.insert(0, '/sandbox/snap')
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            import mod_old, mod_new
    except BaseException as imp_exc:
        print(json.dumps({'executed': False, 'error': f'Import failed: {type(imp_exc).__name__}: {imp_exc}'}))
        sys.exit(0)
    r_old = _call_mod(mod_old, bp=bp_old)
    r_new = _call_mod(mod_new, bp=bp_new)

diverged = _key(r_old) != _key(r_new)
if r_old.get('ok') and r_new.get('ok') and (not r_old.get('serializable') or not r_new.get('serializable')):
    non_ret = (r_old['stdout'], r_old['stderr'], r_old.get('warnings', []), r_old.get('mutated_args', {}), r_old.get('self_state_diff', {}), r_old.get('global_state_diff', {})) != (r_new['stdout'], r_new['stderr'], r_new.get('warnings', []), r_new.get('mutated_args', {}), r_new.get('self_state_diff', {}), r_new.get('global_state_diff', {}))
    diverged = bool(non_ret)
print(json.dumps({'executed': True, 'diverged': diverged, 'old': r_old, 'new': r_new}, default=repr))
"""

_REPRO_WORKER_SCRIPT = f"{_REPRO_HEADER}\n{STATE_SNAPSHOT_WORKER_SRC}\n{_REPRO_BODY}"


@dataclass(frozen=True)
class ReproVerificationResult:
    """Distinguishes execution, behavioural difference, contract violation, and verified regression."""

    executed: bool
    demonstrated_difference: bool
    demonstrated_contract_violation: bool
    verified_regression: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "executed": self.executed,
            "demonstrated_difference": self.demonstrated_difference,
            "demonstrated_contract_violation": self.demonstrated_contract_violation,
            "verified_regression": self.verified_regression,
            "detail": self.detail,
        }


def _resolve_snapshot_sources(
    repro_item: dict[str, Any],
    *,
    old_source: str | None,
    new_source: str | None,
    repo_root: str | None,
    base_rev: str | None,
    head_rev: str | None,
) -> tuple[str | None, str | None]:
    if old_source is not None and new_source is not None:
        return old_source, new_source
    rel_file = str(repro_item.get("file") or "")
    if not repo_root or not rel_file:
        return old_source, new_source
    resolved_old = old_source
    resolved_new = new_source
    if resolved_old is None and base_rev:
        resolved_old = get_file_at_revision(repo_root, base_rev, rel_file)
    if resolved_new is None and head_rev:
        resolved_new = get_file_at_revision(repo_root, head_rev, rel_file)
    return resolved_old, resolved_new


def _build_verification_outcome(
    out: dict[str, Any],
    *,
    contract_violated: bool | None,
) -> ReproVerificationResult:
    if not out.get("executed"):
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail=str(out.get("error") or "Reproducer did not execute."),
        )
    diff = bool(out.get("diverged"))
    if not diff:
        return ReproVerificationResult(
            executed=True, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False,
            detail="Reproducer executed in sandbox, but old and new snapshots produced matching outcomes.",
        )
    c_viol = bool(contract_violated)
    if c_viol:
        return ReproVerificationResult(
            executed=True, demonstrated_difference=True, demonstrated_contract_violation=True,
            verified_regression=True,
            detail="Reproducer executed in sandbox, demonstrated behavioural divergence, and violated an explicit contract (verified regression).",
        )
    return ReproVerificationResult(
        executed=True, demonstrated_difference=True, demonstrated_contract_violation=False,
        verified_regression=False,
        detail="Reproducer executed in sandbox and demonstrated a behavioural difference, but no applicable contract violation was established.",
    )


def verify_reproducer(
    repro_item: dict[str, Any],
    *,
    old_source: str | None = None,
    new_source: str | None = None,
    repo_root: str | None = None,
    base_rev: str | None = None,
    head_rev: str | None = None,
    allow_execution: bool = False,
    sandbox: OsSandbox | None = None,
    contract_violated: bool | None = None,
    timeout_s: float = 6.0,
    old_tree: dict[str, str] | None = None,
    new_tree: dict[str, str] | None = None,
    old_file_path: str | None = None,
    blueprint_old: dict[str, Any] | None = None,
    blueprint_new: dict[str, Any] | None = None,
) -> ReproVerificationResult:
    """Execute a generated reproducer witness inside OsSandbox without touching the target repo."""
    if not allow_execution:
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail="Execution disabled by policy (allow_execution=False); reproducer not run.",
        )
    sb = sandbox or OsSandbox()
    if not sb.is_available():
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail="OS-level sandbox unavailable; reproducer not run.",
        )
    rel_file = str(repro_item.get("file") or "")
    eff_old_file = old_file_path or rel_file
    use_pkg = bool((old_tree and new_tree) or (repo_root and base_rev and head_rev and base_rev != head_rev)) and bool(rel_file)
    witness = repro_item.get("verified_witness") or {}
    if use_pkg:
        mod_new = mod_name_from_rel(rel_file)
        mod_old = mod_name_from_rel(eff_old_file)
        try:
            with stage_package_snapshot_pair(
                old_tree=old_tree, new_tree=new_tree,
                repo_root=repo_root, base_rev=base_rev, head_rev=head_rev,
                is_git=bool(repo_root), priority_files=[rel_file, eff_old_file],
            ) as staged:
                payload = json.dumps({
                    "func_name": str(repro_item.get("function") or ""),
                    "witness": witness,
                    "module_name": mod_new or None,
                    "old_module_name": mod_old or None,
                    "old_subpaths": list(staged.old_subpaths),
                    "new_subpaths": list(staged.new_subpaths),
                    "blueprint_old": blueprint_old,
                    "blueprint_new": blueprint_new,
                })
                res = sb.run_python_script(_REPRO_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=str(staged.root_dir), timeout_s=timeout_s)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return ReproVerificationResult(
                executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
                verified_regression=False, detail=f"Sandbox execution blocked: {exc}",
            )
    else:
        src_old, src_new = _resolve_snapshot_sources(
            repro_item, old_source=old_source, new_source=new_source,
            repo_root=repo_root, base_rev=base_rev, head_rev=head_rev,
        )
        if src_old is None or src_new is None:
            return ReproVerificationResult(
                executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
                verified_regression=False, detail="Snapshot sources unavailable for isolated reproducer verification.",
            )
        payload = json.dumps({
            "func_name": str(repro_item.get("function") or ""),
            "witness": witness,
            "blueprint_old": blueprint_old,
            "blueprint_new": blueprint_new,
        })
        with tempfile.TemporaryDirectory(prefix="tracelens_repro_") as snap_dir:
            Path(snap_dir, "mod_old.py").write_text(src_old, encoding="utf-8")
            Path(snap_dir, "mod_new.py").write_text(src_new, encoding="utf-8")
            try:
                res = sb.run_python_script(_REPRO_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=timeout_s)
            except (SandboxUnavailableError, OSError, Exception) as exc:
                return ReproVerificationResult(
                    executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
                    verified_regression=False, detail=f"Sandbox execution blocked: {exc}",
                )
    if res.returncode == 124 or "timed out" in (res.stderr or "").lower():
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail=f"Reproducer sandbox execution timed out after {timeout_s}s.",
        )
    if res.returncode != 0 or not res.stdout.strip():
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail=f"Reproducer worker exited rc={res.returncode}.",
        )
    try:
        out = json.loads(res.stdout.strip())
    except json.JSONDecodeError as exc:
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail=f"Invalid worker JSON output: {exc}",
        )
    return _build_verification_outcome(out, contract_violated=contract_violated)
