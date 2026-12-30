"""Fail-closed OsSandbox caller execution helper for causal propagation (Stage 3)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tracelens.sandbox import OsSandbox, SandboxUnavailableError

_PROP_WORKER_SCRIPT = r"""
import asyncio, contextlib, copy, importlib, inspect, io, json, sys
cfg = json.loads(sys.argv[1])
targets = set(cfg['trace_targets'])

def _run_side(snap_root, mod_name, caller_short, kwargs):
    sys.path.insert(0, snap_root)
    sys.path_importer_cache.clear()
    importlib.invalidate_caches()
    pre_mods = set(sys.modules)
    invoked = {'hit': False}
    def _prof(frame, event, arg):
        if event == 'call' and frame.f_code.co_name in targets:
            invoked['hit'] = True
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            mod = importlib.import_module(mod_name)
            fn = getattr(mod, caller_short)
            sys.setprofile(_prof)
            try:
                res = fn(**copy.deepcopy(kwargs))
                if inspect.iscoroutine(res):
                    res = asyncio.run(res)
            finally:
                sys.setprofile(None)
        return {'ok': True, 'invoked': invoked['hit'], 'repr': repr(res), 'val': res}
    except BaseException as exc:
        return {'ok': False, 'invoked': invoked['hit'], 'exc': f'{type(exc).__name__}: {exc}'}
    finally:
        for k in set(sys.modules) - pre_mods:
            m = sys.modules.get(k)
            mf = getattr(m, '__file__', None) or ''
            mp = list(getattr(m, '__path__', ()) or ())
            if not mf or mf.startswith(snap_root) or any(str(p).startswith(snap_root) for p in mp):
                sys.modules.pop(k, None)
        sys.path_importer_cache.clear()
        importlib.invalidate_caches()
        if snap_root in sys.path:
            sys.path.remove(snap_root)

r_old = _run_side('/sandbox/snap/old', cfg['mod_name'], cfg['caller_short'], cfg['inputs'])
r_new = _run_side('/sandbox/snap/new', cfg['mod_name'], cfg['caller_short'], cfg['inputs'])
if r_old['ok'] != r_new['ok']:
    div = True
elif not r_old['ok']:
    div = r_old['exc'].split(':', 1)[0] != r_new['exc'].split(':', 1)[0]
else:
    v1, v2 = r_old['val'], r_new['val']
    div = (v1 != v2) or (type(v1) is not type(v2))
print(json.dumps({
    'old': {k: v for k, v in r_old.items() if k != 'val'},
    'new': {k: v for k, v in r_new.items() if k != 'val'},
    'invoked': bool(r_old.get('invoked') or r_new.get('invoked')),
    'diverged': div,
}, default=repr))
"""


def mod_name_from_file(rel_path: str) -> str:
    """Convert a repository-relative Python path to a module import name."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        return norm[: -len("/__init__.py")].replace("/", ".")
    return norm[:-3].replace("/", ".") if norm.endswith(".py") else norm.replace("/", ".")


def execute_caller_in_sandbox(
    sb: OsSandbox,
    old_tree: dict[str, str],
    new_tree: dict[str, str],
    caller_file: str,
    caller_short: str,
    trace_targets: list[str],
    caller_input: dict[str, Any],
) -> dict[str, Any] | None:
    """Run old/new caller snapshots inside fail-closed OsSandbox and return outcome payload."""
    if not sb.is_available():
        return None
    payload = json.dumps({
        "mod_name": mod_name_from_file(caller_file),
        "caller_short": caller_short,
        "trace_targets": trace_targets,
        "inputs": caller_input,
    })
    with tempfile.TemporaryDirectory(prefix="tracelens_prop_") as snap:
        for side, tree in (("old", old_tree), ("new", new_tree)):
            base = Path(snap) / side
            for rel, txt in tree.items():
                p = base / (rel[4:] if rel.startswith("src/") else rel)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")
        try:
            res = sb.run_python_script(_PROP_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap, timeout_s=6.0)
        except (SandboxUnavailableError, OSError):
            return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        return json.loads(res.stdout.strip())
    except json.JSONDecodeError:
        return None
