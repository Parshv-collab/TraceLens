"""Multi-check candidate patch proposal and isolated verification (Stage 4 Batch 4D)."""

from __future__ import annotations

import ast
import difflib
import json
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from tracelens.contracts import PropagationEpistemic
from tracelens.sandbox import OsSandbox, SandboxUnavailableError

_PATCH_CHECK_WORKER = r"""
import asyncio, contextlib, copy, inspect, io, json, math, struct, sys
sys.path.insert(0, '/sandbox/snap')
try:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        import mod_old, mod_patched
except BaseException as exc:
    print(json.dumps({'executed': False, 'error': f'Import failed: {type(exc).__name__}: {exc}'}))
    sys.exit(0)

cfg = json.loads(sys.argv[1])
fname = cfg['func_name'].split('.')[-1]
fn_old = getattr(mod_old, fname, None)
fn_pat = getattr(mod_patched, fname, None)
if fn_old is None or fn_pat is None:
    print(json.dumps({'executed': False, 'error': f'Callable {fname} not found'}))
    sys.exit(0)

def _val_tok(v):
    if v is None or isinstance(v, (bool, int, str)):
        return [type(v).__name__, v]
    if isinstance(v, float):
        return ['float_nan'] if math.isnan(v) else ['float_bits', struct.pack('!d', v).hex()]
    if isinstance(v, (list, tuple)):
        return [type(v).__name__, [_val_tok(x) for x in v]]
    if isinstance(v, dict):
        return ['dict', sorted(([_val_tok(k), _val_tok(val)] for k, val in v.items()), key=lambda p: json.dumps(p, sort_keys=True))]
    return [type(v).__qualname__, repr(v)]

def _call(fn, args_dict):
    ob, eb = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
            res = fn(**copy.deepcopy(args_dict))
            if inspect.iscoroutine(res):
                res = asyncio.run(res)
            elif inspect.isgenerator(res):
                res = list(res)
        return {'ok': True, 'val_token': _val_tok(res), 'repr': repr(res), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}
    except BaseException as exc:
        return {'ok': False, 'exc_type': type(exc).__qualname__, 'exc_msg': str(exc), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()}

def _same(a, b):
    if a['ok'] != b['ok']:
        return False
    if not a['ok']:
        return (a['exc_type'], a['exc_msg'], a['stdout'], a['stderr']) == (b['exc_type'], b['exc_msg'], b['stdout'], b['stderr'])
    return (a['val_token'], a['stdout'], a['stderr']) == (b['val_token'], b['stdout'], b['stderr'])

results = {}
for group_name, inputs_list in cfg['groups'].items():
    failures = []
    for idx, inp in enumerate(inputs_list):
        ro = _call(fn_old, inp)
        rp = _call(fn_pat, inp)
        if not _same(ro, rp):
            failures.append({'index': idx, 'inputs': inp, 'expected': ro, 'actual': rp})
    results[group_name] = {'total': len(inputs_list), 'passed': len(failures) == 0, 'failures': failures}

print(json.dumps({'executed': True, 'groups': results}, default=repr))
"""

_PYTEST_SANDBOX_WORKER = r"""
import contextlib, io, json, sys
import pytest
sys.path.insert(0, '/sandbox/snap')
buf = io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
    rc = pytest.main(['-q', '--tb=short', '/sandbox/snap/tests'])
print(json.dumps({'executed': True, 'returncode': int(rc), 'output': buf.getvalue()[-2000:]}))
"""


@dataclass(frozen=True)
class PatchCheckOutcome:
    """Outcome of a single independent verification check on a candidate patch."""

    name: str
    applicable: bool
    executed: bool
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "applicable": self.applicable,
            "executed": self.executed,
            "passed": self.passed,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PatchVerificationResult:
    """Multi-check verification result with strictly separated lifecycle states."""

    strategy: str
    file_path: str
    func_name: str
    unified_diff: str
    patch_generated: bool
    patch_applied: bool
    patch_executed: bool
    behavioral_checks_passed: bool
    patch_verified: bool
    epistemic_status: PropagationEpistemic
    checks: tuple[PatchCheckOutcome, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "file_path": self.file_path,
            "func_name": self.func_name,
            "unified_diff": self.unified_diff,
            "patch_generated": self.patch_generated,
            "patch_applied": self.patch_applied,
            "patch_executed": self.patch_executed,
            "behavioral_checks_passed": self.behavioral_checks_passed,
            "patch_verified": self.patch_verified,
            "epistemic_status": self.epistemic_status.value,
            "checks": [c.to_dict() for c in self.checks],
            "detail": self.detail,
        }


def _find_func_span(src: str, func_name: str) -> tuple[int, int, str] | None:
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return None
    short = func_name.split(".")[-1]
    for node in ast.walk(mod):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == short:
            if node.end_lineno is not None:
                lines = src.splitlines(keepends=True)
                seg = "".join(lines[node.lineno - 1 : node.end_lineno])
                return node.lineno - 1, node.end_lineno, seg
    return None


def generate_function_restore_patch(
    old_source: str, new_source: str, *, file_path: str, func_name: str,
) -> tuple[str, str] | None:
    """Generate a full function-level patched source and unified diff restoring `old_source` semantics."""
    old_span = _find_func_span(old_source, func_name)
    new_span = _find_func_span(new_source, func_name)
    if old_span is None or new_span is None:
        return None
    new_lines = new_source.splitlines(keepends=True)
    patched = "".join(new_lines[: new_span[0]]) + old_span[2] + "".join(new_lines[new_span[1] :])
    if patched == new_source:
        return None
    diff = "\n".join(
        difflib.unified_diff(
            new_source.splitlines(), patched.splitlines(),
            fromfile=f"a/{file_path}", tofile=f"b/{file_path}", lineterm="",
        )
    )
    return patched, diff


def _run_behavioral_checks_sandboxed(
    sb: OsSandbox, old_source: str, patched_source: str, func_name: str,
    groups: dict[str, list[dict[str, Any]]], timeout_s: float,
) -> tuple[bool, dict[str, Any], str]:
    payload = json.dumps({"func_name": func_name, "groups": groups})
    with tempfile.TemporaryDirectory(prefix="tracelens_patch_") as snap_dir:
        Path(snap_dir, "mod_old.py").write_text(old_source, encoding="utf-8")
        Path(snap_dir, "mod_patched.py").write_text(patched_source, encoding="utf-8")
        try:
            res = sb.run_python_script(_PATCH_CHECK_WORKER, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=timeout_s)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return False, {}, f"Sandbox execution blocked: {exc}"
    if res.returncode != 0 or not res.stdout.strip():
        return False, {}, f"Patch verification worker exited rc={res.returncode}."
    out = json.loads(res.stdout.strip())
    if not out.get("executed"):
        return False, {}, str(out.get("error") or "Worker did not execute patch.")
    return True, dict(out.get("groups") or {}), ""


def _run_repo_tests_sandboxed(
    sb: OsSandbox, repo_root: str, file_path: str, patched_source: str, timeout_s: float,
) -> PatchCheckOutcome:
    tests_src = Path(repo_root) / "tests"
    if not tests_src.is_dir():
        return PatchCheckOutcome("repo_tests", False, False, True, "No repository tests directory found.")
    with tempfile.TemporaryDirectory(prefix="tracelens_patch_tests_") as snap_dir:
        snap_path = Path(snap_dir)
        for item in Path(repo_root).iterdir():
            if item.name in (".git", ".venv", "__pycache__", ".pytest_cache"):
                continue
            dst = snap_path / item.name
            if item.is_dir():
                shutil.copytree(item, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            elif item.is_file():
                shutil.copy2(item, dst)
        target = snap_path / file_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(patched_source, encoding="utf-8")
        try:
            res = sb.run_python_script(_PYTEST_SANDBOX_WORKER, snapshot_dir=snap_dir, timeout_s=timeout_s)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return PatchCheckOutcome("repo_tests", True, False, False, f"Sandbox blocked repo tests: {exc}")
    if res.returncode != 0 or not res.stdout.strip():
        return PatchCheckOutcome("repo_tests", True, False, False, f"Repo tests worker exited rc={res.returncode}.")
    out = json.loads(res.stdout.strip())
    rc = int(out.get("returncode", 1))
    return PatchCheckOutcome("repo_tests", True, True, rc == 0, f"pytest exited rc={rc} in isolated snapshot.")


def _group_outcome(name: str, inputs: Sequence[dict[str, Any]], raw: dict[str, Any]) -> PatchCheckOutcome:
    if not inputs:
        return PatchCheckOutcome(name, False, False, True, f"No {name} inputs supplied.")
    g = raw.get(name) or {}
    if g.get("passed"):
        return PatchCheckOutcome(name, True, True, True, f"All {g.get('total', len(inputs))} {name} check(s) matched old semantics.")
    failures = g.get("failures") or ()
    return PatchCheckOutcome(name, True, True, False, f"{len(failures)} of {g.get('total', len(inputs))} {name} check(s) failed.")


def propose_and_verify_patch(
    old_source: str,
    new_source: str,
    *,
    file_path: str,
    func_name: str,
    triggering_witnesses: Sequence[dict[str, Any]],
    unaffected_inputs: Sequence[dict[str, Any]] = (),
    additional_witnesses: Sequence[dict[str, Any]] = (),
    candidate_patched_source: str | None = None,
    strategy: str = "restore_function",
    repo_root: str | None = None,
    allow_execution: bool = False,
    sandbox: OsSandbox | None = None,
    timeout_s: float = 8.0,
) -> PatchVerificationResult:
    """Propose or accept a candidate patch and verify it in isolated snapshots without touching `repo_root`."""
    if candidate_patched_source is not None:
        patched_source = candidate_patched_source
        diff = "\n".join(difflib.unified_diff(new_source.splitlines(), patched_source.splitlines(), fromfile=f"a/{file_path}", tofile=f"b/{file_path}", lineterm=""))
    else:
        gen = generate_function_restore_patch(old_source, new_source, file_path=file_path, func_name=func_name)
        if gen is None:
            return PatchVerificationResult(
                strategy, file_path, func_name, "", False, False, False, False, False,
                PropagationEpistemic.UNKNOWN, (), "Could not synthesize a function-level candidate patch.",
            )
        patched_source, diff = gen

    try:
        ast.parse(patched_source)
    except SyntaxError as exc:
        return PatchVerificationResult(
            strategy, file_path, func_name, diff, True, False, False, False, False,
            PropagationEpistemic.UNKNOWN, (), f"Patched source failed syntax validation: {exc}",
        )

    if not allow_execution:
        return PatchVerificationResult(
            strategy, file_path, func_name, diff, True, True, False, False, False,
            PropagationEpistemic.UNKNOWN, (), "Execution disabled by policy (allow_execution=False); patch not executed.",
        )
    sb = sandbox or OsSandbox()
    if not sb.is_available():
        return PatchVerificationResult(
            strategy, file_path, func_name, diff, True, True, False, False, False,
            PropagationEpistemic.UNKNOWN, (), "OS-level sandbox unavailable; patch not executed.",
        )

    groups = {
        "triggering_witnesses": [dict(w) for w in triggering_witnesses],
        "unaffected_inputs": [dict(u) for u in unaffected_inputs],
        "additional_witnesses": [dict(a) for a in additional_witnesses],
    }
    executed, raw_groups, err = _run_behavioral_checks_sandboxed(sb, old_source, patched_source, func_name, groups, timeout_s)
    if not executed:
        return PatchVerificationResult(
            strategy, file_path, func_name, diff, True, True, False, False, False,
            PropagationEpistemic.UNKNOWN, (), err,
        )

    checks = [
        _group_outcome("triggering_witnesses", triggering_witnesses, raw_groups),
        _group_outcome("unaffected_inputs", unaffected_inputs, raw_groups),
        _group_outcome("additional_witnesses", additional_witnesses, raw_groups),
    ]
    if repo_root:
        checks.append(_run_repo_tests_sandboxed(sb, repo_root, file_path, patched_source, timeout_s))

    applicable_checks = [c for c in checks if c.applicable]
    beh_checks = [c for c in checks[:3] if c.applicable]
    beh_ok = bool(beh_checks) and all(c.passed and c.executed for c in beh_checks)
    all_ok = bool(applicable_checks) and all(c.passed and c.executed for c in applicable_checks)
    epistemic = PropagationEpistemic.EXPERIMENTALLY_OBSERVED if all_ok else PropagationEpistemic.UNKNOWN
    if not applicable_checks:
        detail = "No applicable patch verification checks were provided; patch cannot be marked verified."
    elif all_ok:
        detail = "All applicable behavioural and repository test checks passed in isolated snapshots (EXPERIMENTALLY_OBSERVED, not PROVEN)."
    else:
        detail = "One or more applicable patch verification checks failed or did not execute."
    return PatchVerificationResult(
        strategy, file_path, func_name, diff, True, True, True, beh_ok, all_ok,
        epistemic, tuple(checks), detail,
    )
