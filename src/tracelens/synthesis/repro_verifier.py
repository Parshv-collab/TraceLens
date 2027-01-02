"""Independent sandboxed verification of generated minimal reproducers (Stage 4 Batch 4C)."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.source.git_scope import get_file_at_revision

_REPRO_WORKER_SCRIPT = r"""
import asyncio, contextlib, copy, inspect, io, itertools, json, math, os, re, struct, sys
sys.path.insert(0, '/sandbox/snap')
try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        import mod_old, mod_new
except BaseException as imp_exc:
    print(json.dumps({'executed': False, 'error': f'Import failed: {type(imp_exc).__name__}: {imp_exc}'}))
    sys.exit(0)

cfg = json.loads(sys.argv[1])
full_name = cfg['func_name']
witness = cfg['witness']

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

def _call(mod):
    ob, eb = io.StringIO(), io.StringIO()
    try:
        call_kw = {k: copy.deepcopy(v) for k, v in witness.items() if not k.startswith('self__')}
        if '.' in full_name:
            cname, mname = full_name.split('.', 1)
            cls = getattr(mod, cname, None)
            if cls is None:
                return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': ''}
            desc = inspect.getattr_static(cls, mname, None)
            if isinstance(desc, (classmethod, staticmethod)):
                fn = getattr(cls, mname)
                with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                    res = fn(**call_kw)
            else:
                obj = cls()
                for k, v in witness.items():
                    if k.startswith('self__') and k[6:].isidentifier():
                        setattr(obj, k[6:], copy.deepcopy(v))
                if isinstance(desc, property):
                    with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                        res = getattr(obj, mname)
                else:
                    fn = getattr(obj, mname, None)
                    if fn is None:
                        return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': ''}
                    with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                        res = fn(**call_kw)
        else:
            fn = getattr(mod, full_name, None)
            if fn is None:
                return {'ok': False, 'exc_type': 'AttributeError', 'exc_msg': f'{full_name} not found', 'stdout': '', 'stderr': ''}
            with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                res = fn(**call_kw)
        if inspect.iscoroutine(res):
            res = asyncio.run(res)
        elif inspect.isgenerator(res) or (hasattr(res, '__next__') and hasattr(res, '__iter__') and not isinstance(res, io.IOBase)):
            res = list(itertools.islice(res, 16))
        return {'ok': True, 'val_token': _val_tok(res), 'repr': repr(res), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
    except BaseException as exc:
        return {'ok': False, 'exc_type': type(exc).__qualname__, 'exc_msg': str(exc), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}

def _key(r):
    if not r['ok']:
        return json.dumps([False, r['exc_type'], r['exc_msg'], r['stdout'], r['stderr']], sort_keys=True)
    return json.dumps([True, r['val_token'], r['stdout'], r['stderr']], sort_keys=True)

r_old = _call(mod_old)
r_new = _call(mod_new)
diverged = _key(r_old) != _key(r_new)
print(json.dumps({'executed': True, 'diverged': diverged, 'old': r_old, 'new': r_new}, default=repr))
"""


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
    src_old, src_new = _resolve_snapshot_sources(
        repro_item, old_source=old_source, new_source=new_source,
        repo_root=repo_root, base_rev=base_rev, head_rev=head_rev,
    )
    if src_old is None or src_new is None:
        return ReproVerificationResult(
            executed=False, demonstrated_difference=False, demonstrated_contract_violation=False,
            verified_regression=False, detail="Snapshot sources unavailable for isolated reproducer verification.",
        )
    witness = repro_item.get("verified_witness") or {}
    payload = json.dumps({"func_name": str(repro_item.get("function") or ""), "witness": witness})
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
