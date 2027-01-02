"""Stage 5C: Isolated pre-fix reproduction and post-fix verification for historical candidates."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Sequence

from tracelens.contracts import ChangeIntentContract, DomainAssumption
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.history_intel.bug_discovery import (
    HistoricalCandidate,
    HistoricalDiscoveryResult,
    HistoricalSnapshotPair,
    reconstruct_commit_snapshots,
)
from tracelens.history_intel.intent_analyzer import HistoricalIntentRecord
from tracelens.history_intel.test_diff_validator import run_changed_tests_sandboxed
from tracelens.investigation.reproducer import _build_repro_script
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.security import RedactionPolicy, validate_git_ref, validate_rel_path
from tracelens.semantic.diff_runner import _extract_target_sig
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS
from tracelens.semantic.effect_scope import analyze_callable_effects, merge_effect_profiles
from tracelens.semantic.input_explorer import explore_callable_inputs
from tracelens.semantic.nondeterminism import StabilityClassification, classify_repeated_runs

_HIST_WORKER_SCRIPT = r"""
import asyncio, contextlib, copy, importlib, inspect, io, itertools, json, math, os, re, struct, sys

cfg = json.loads(sys.argv[1])
mod_name = cfg['module_name']
fname = cfg['func_name']
kind = cfg.get('callable_kind', 'function')
pos_names = cfg['pos_names']
kwonly_names = cfg['kwonly_names']
max_items = int(cfg.get('max_items', 16))
repeat_runs = max(1, int(cfg.get('repeat_runs', 3)))
cases = cfg['cases']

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

def _run_side(tree_subdir):
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        _root = os.path.join('/sandbox/snap', tree_subdir)
        _src = os.path.join(_root, 'src')
        sys.path.insert(0, _src if os.path.isdir(_src) else _root)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod = importlib.import_module(mod_name)
        except BaseException as exc:
            out = {'import_error': f'{type(exc).__qualname__}: {exc}'}
            os.write(w_fd, json.dumps(out).encode('utf-8'))
            os.close(w_fd)
            os._exit(0)
        per_case = []
        for item in cases:
            runs = []
            for _ in range(repeat_runs):
                inp = item['inputs']
                ob, eb = io.StringIO(), io.StringIO()
                try:
                    with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                        pos_args = [_decode_probe_val(copy.deepcopy(inp[p])) for p in pos_names if p in inp]
                        kw_args = {_decode_probe_val(k): _decode_probe_val(copy.deepcopy(inp[k])) for k in kwonly_names if k in inp}
                        fn = _resolve(mod)
                        if fn is None:
                            raise AttributeError(f'Callable {fname} not found in {mod_name}')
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
                    runs.append({'ok': True, 'val_token': _val_tok(res), 'repr': repr(res), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()})
                except BaseException as exc:
                    runs.append({'ok': False, 'exc_type': type(exc).__qualname__, 'exc_msg': str(exc), 'stdout': ob.getvalue(), 'stderr': eb.getvalue()})
            per_case.append(runs)
        os.write(w_fd, json.dumps({'ok': True, 'per_case': per_case}, default=repr).encode('utf-8'))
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
    return json.loads(b''.join(chunks).decode('utf-8'))

old_res = _run_side('old_tree')
new_res = _run_side('new_tree')
print('__TRACELENS_RESULT__' + json.dumps({'old': old_res, 'new': new_res}, default=repr))
"""


class HistoricalFixVerdict(str, Enum):
    """Strict Stage 5C classification for historical bug-fix validation."""

    VALIDATED_HISTORICAL_FIX = "VALIDATED_HISTORICAL_FIX"
    PARTIALLY_VALIDATED = "PARTIALLY_VALIDATED"
    UNVERIFIED_HISTORICAL_FIX = "UNVERIFIED_HISTORICAL_FIX"
    FIX_NOT_CONFIRMED = "FIX_NOT_CONFIRMED"
    HISTORICAL_ANALYSIS_UNSUPPORTED = "HISTORICAL_ANALYSIS_UNSUPPORTED"
    HISTORICAL_ANALYSIS_ERROR = "HISTORICAL_ANALYSIS_ERROR"


@dataclass(frozen=True)
class HistoricalExecutionObservation:
    """Single isolated execution observation on a historical snapshot."""

    revision_sha: str
    inputs: dict[str, Any]
    ok: bool
    return_repr: str | None
    exception_type: str | None
    exception_msg: str | None
    stdout: str
    stderr: str
    executed: bool
    environment_note: str = "OsSandbox"

    def to_dict(self) -> dict[str, Any]:
        return {
            "revision_sha": self.revision_sha,
            "inputs": self.inputs,
            "ok": self.ok,
            "return_repr": self.return_repr,
            "exception_type": self.exception_type,
            "exception_msg": self.exception_msg,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "executed": self.executed,
            "environment_note": self.environment_note,
        }


@dataclass(frozen=True)
class HistoricalValidationResult:
    """Complete Stage 5C validation record for one historical commit/function."""

    commit_sha: str
    parent_sha: str | None
    file_path: str
    func_name: str
    classification: HistoricalFixVerdict
    intent_record: HistoricalIntentRecord | None
    reproducer_inputs: dict[str, Any] | None
    repro_script: str
    pre_fix_observations: tuple[HistoricalExecutionObservation, ...]
    post_fix_observations: tuple[HistoricalExecutionObservation, ...]
    unaffected_observations: tuple[dict[str, Any], ...]
    contract_violated: bool | None
    additional_behavioural_changes: tuple[str, ...]
    checked_unaffected_count: int
    history_complete: bool
    missing_objects: tuple[str, ...]
    limitations: tuple[str, ...]
    evidence_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "parent_sha": self.parent_sha,
            "file_path": self.file_path,
            "func_name": self.func_name,
            "classification": self.classification.value,
            "intent_record": self.intent_record.to_dict() if self.intent_record else None,
            "reproducer_inputs": self.reproducer_inputs,
            "repro_script": self.repro_script,
            "pre_fix_observations": [o.to_dict() for o in self.pre_fix_observations],
            "post_fix_observations": [o.to_dict() for o in self.post_fix_observations],
            "unaffected_observations": list(self.unaffected_observations),
            "contract_violated": self.contract_violated,
            "additional_behavioural_changes": list(self.additional_behavioural_changes),
            "checked_unaffected_count": self.checked_unaffected_count,
            "history_complete": self.history_complete,
            "missing_objects": list(self.missing_objects),
            "limitations": list(self.limitations),
            "evidence_summary": self.evidence_summary,
        }


def _module_name_from_path(rel_path: str) -> str:
    mod = rel_path.removesuffix(".py").replace("/", ".").lstrip(".")
    return mod[4:] if mod.startswith("src.") else mod


def _materialize_tree(repo_root: str, rev_sha: str, dest_dir: Path) -> None:
    """Materialize the full commit tree (source, tests, configs and data fixtures)."""
    validate_git_ref(rev_sha)
    res = subprocess.run(
        ["git", "-C", repo_root, "archive", "--format=tar", rev_sha],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout:
        return
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as tf:
        for member in tf.getmembers():
            validate_rel_path(member.name.lstrip("./"))
        tf.extractall(dest_dir, filter="data")


def _to_obs(
    rev_sha: str, inputs: dict[str, Any], raw: dict[str, Any], redaction: RedactionPolicy,
) -> HistoricalExecutionObservation:
    ret = raw.get("repr")
    exc_m = raw.get("exc_msg")
    return HistoricalExecutionObservation(
        revision_sha=rev_sha,
        inputs=redact_preserving_schema(dict(inputs), redaction),
        ok=bool(raw.get("ok")),
        return_repr=redaction.redact_text(str(ret)) if ret is not None else None,
        exception_type=raw.get("exc_type"),
        exception_msg=redaction.redact_text(str(exc_m)) if exc_m is not None else None,
        stdout=redaction.redact_text(str(raw.get("stdout") or "")),
        stderr=redaction.redact_text(str(raw.get("stderr") or "")),
        executed=True,
    )


def _parse_historical_worker_output(raw_stdout: str) -> dict[str, Any] | None:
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


def _unsupported_result(
    candidate: HistoricalCandidate, file_path: str, func_name: str, summary: str,
    *, verdict: HistoricalFixVerdict = HistoricalFixVerdict.HISTORICAL_ANALYSIS_UNSUPPORTED,
    intent_record: HistoricalIntentRecord | None = None, discovery: HistoricalDiscoveryResult | None = None,
    extra_limitations: Sequence[str] = (),
) -> HistoricalValidationResult:
    lims = tuple(dict.fromkeys([*candidate.limitations, *extra_limitations, summary]))
    return HistoricalValidationResult(
        commit_sha=candidate.commit_sha, parent_sha=candidate.selected_parent_sha,
        file_path=file_path, func_name=func_name, classification=verdict,
        intent_record=intent_record, reproducer_inputs=None, repro_script="",
        pre_fix_observations=(), post_fix_observations=(), unaffected_observations=(),
        contract_violated=None, additional_behavioural_changes=(), checked_unaffected_count=0,
        history_complete=discovery.history_complete if discovery else True,
        missing_objects=discovery.missing_objects if discovery else (),
        limitations=lims, evidence_summary=summary,
    )


def _contract_examples(
    contract: ChangeIntentContract | None, file_path: str, func_name: str,
) -> list[dict[str, Any]]:
    if contract is None:
        return []
    out: list[dict[str, Any]] = []
    short = func_name.split(".")[-1]
    for req in contract.requirements:
        if req.target_file and req.target_file != file_path:
            continue
        if req.target_symbol and req.target_symbol.split(".")[-1] != short:
            continue
        for ex in req.expected_examples:
            if isinstance(ex, dict):
                out.append(dict(ex))
    return out


def _evaluate_oracle(
    oracle: Callable[[dict[str, Any], HistoricalExecutionObservation], bool] | None,
    inputs: dict[str, Any], obs: HistoricalExecutionObservation,
) -> bool | None:
    if oracle is None:
        return None
    try:
        return bool(oracle(inputs, obs))
    except Exception:
        return None


def validate_historical_fix(
    discovery: HistoricalDiscoveryResult,
    candidate: HistoricalCandidate,
    *,
    file_path: str,
    func_name: str,
    allow_execution: bool = False,
    sandbox: OsSandbox | None = None,
    intent_record: HistoricalIntentRecord | None = None,
    intent_contract: ChangeIntentContract | None = None,
    expected_oracle: Callable[[dict[str, Any], HistoricalExecutionObservation], bool] | None = None,
    defect_inputs: Sequence[dict[str, Any]] = (),
    unaffected_inputs: Sequence[dict[str, Any]] = (),
    repeat_runs: int = 3,
    timeout_s: float = 8.0,
    redaction_policy: RedactionPolicy | None = None,
) -> HistoricalValidationResult:
    """Reproduce pre-fix behaviour and verify post-fix correction inside OsSandbox."""
    if candidate.status == "unsupported" or candidate.selected_parent_sha is None:
        return _unsupported_result(
            candidate, file_path, func_name, "Parent snapshot unavailable; historical fix validation is unsupported.",
            intent_record=intent_record, discovery=discovery,
        )
    snaps = reconstruct_commit_snapshots(discovery.repo_root, candidate, file_paths=(file_path,))
    snap: HistoricalSnapshotPair = snaps[0]
    if snap.status != "loaded" or snap.old_source is None or snap.new_source is None:
        return _unsupported_result(
            candidate, file_path, func_name, f"Snapshot '{file_path}' is '{snap.status}': {snap.limitation}",
            intent_record=intent_record, discovery=discovery,
        )
    if not allow_execution:
        return _unsupported_result(
            candidate, file_path, func_name, "Execution disabled by policy (allow_execution=False); historical snapshots not executed.",
            intent_record=intent_record, discovery=discovery,
        )
    sb = sandbox or OsSandbox()
    if not sb.is_available():
        return _unsupported_result(
            candidate, file_path, func_name, "OS-level sandbox unavailable; historical execution disabled (no host fallback).",
            intent_record=intent_record, discovery=discovery,
        )

    if func_name == "<module>":
        td_res = _try_changed_tests_result(
            discovery, candidate, file_path, func_name,
            intent_record=intent_record, sandbox=sb,
            repeat_runs=repeat_runs, timeout_s=max(timeout_s, 15.0),
            redaction=redaction_policy or RedactionPolicy(),
        )
        if td_res is not None:
            return td_res
        return _unsupported_result(
            candidate, file_path, func_name,
            "No changed non-test Python function to validate and changed tests did not demonstrate a regression.",
            intent_record=intent_record, discovery=discovery,
        )
    eff_prof = merge_effect_profiles(analyze_callable_effects(snap.old_source, func_name), analyze_callable_effects(snap.new_source, func_name))
    if eff_prof.has_blocking_sinks:
        sink_note = f"Blocking side-effect sinks detected ({eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))}); direct callable fuzzing skipped."
        td_res = _try_changed_tests_result(
            discovery, candidate, file_path, func_name,
            intent_record=intent_record, sandbox=sb,
            repeat_runs=repeat_runs, timeout_s=max(timeout_s, 15.0),
            redaction=redaction_policy or RedactionPolicy(),
            extra_limitations=(sink_note,),
        )
        if td_res is not None:
            return td_res
        return _unsupported_result(
            candidate, file_path, func_name,
            f"Blocking side-effect sinks detected ({eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))}); skipped historical execution.",
            intent_record=intent_record, discovery=discovery,
        )
    try:
        fn_o, pos_o, kw_o, opt_o, ann_o, kind_o = _extract_target_sig(snap.old_source, func_name)
        fn_n, pos_n, kw_n, opt_n, ann_n, kind_n = _extract_target_sig(snap.new_source, func_name)
    except (SyntaxError, ValueError) as exc:
        td_res = _try_changed_tests_result(
            discovery, candidate, file_path, func_name,
            intent_record=intent_record, sandbox=sb,
            repeat_runs=repeat_runs, timeout_s=max(timeout_s, 15.0),
            redaction=redaction_policy or RedactionPolicy(),
        )
        if td_res is not None:
            return td_res
        return _unsupported_result(
            candidate, file_path, func_name, f"Signature extraction failed: {exc}",
            intent_record=intent_record, discovery=discovery,
        )
    if pos_o != pos_n or kw_o != kw_n:
        return _unsupported_result(
            candidate, file_path, func_name, f"Callable signatures differ between snapshots: {pos_o} vs {pos_n}.",
            intent_record=intent_record, discovery=discovery,
        )

    c_inputs = [*defect_inputs, *_contract_examples(intent_contract, file_path, func_name)]
    generated = explore_callable_inputs(
        [fn_o, fn_n], pos_n, kw_n, opt_o | opt_n, {**ann_o, **ann_n},
        contract_inputs=c_inputs or None,
        observed_inputs=list(unaffected_inputs) if unaffected_inputs else None,
    )
    cases = [g.to_case_dict() for g in generated]
    payload = json.dumps({
        "module_name": _module_name_from_path(file_path), "func_name": func_name,
        "callable_kind": kind_n,
        "pos_names": pos_n, "kwonly_names": kw_n,
        "max_items": max(4, DomainAssumption().container_max_len),
        "repeat_runs": max(1, repeat_runs), "cases": cases,
    })

    with tempfile.TemporaryDirectory(prefix="tracelens_hist5c_") as snap_dir:
        old_dir, new_dir = Path(snap_dir, "old_tree"), Path(snap_dir, "new_tree")
        _materialize_tree(discovery.repo_root, candidate.selected_parent_sha, old_dir)
        _materialize_tree(discovery.repo_root, candidate.commit_sha, new_dir)
        try:
            res = sb.run_python_script(_HIST_WORKER_SCRIPT, script_args=(payload,), snapshot_dir=snap_dir, timeout_s=timeout_s)
        except (SandboxUnavailableError, OSError, Exception) as exc:
            return _unsupported_result(
                candidate, file_path, func_name, f"Sandbox execution blocked: {exc}",
                verdict=HistoricalFixVerdict.HISTORICAL_ANALYSIS_ERROR, intent_record=intent_record, discovery=discovery,
            )

    if res.returncode == 124 or "timed out" in (res.stderr or "").lower():
        return _unsupported_result(
            candidate, file_path, func_name, f"Historical sandbox execution timed out after {timeout_s}s.",
            verdict=HistoricalFixVerdict.HISTORICAL_ANALYSIS_ERROR, intent_record=intent_record, discovery=discovery,
        )
    if res.returncode != 0 or not res.stdout.strip():
        return _unsupported_result(
            candidate, file_path, func_name, f"Historical sandbox worker failed (rc={res.returncode}).",
            verdict=HistoricalFixVerdict.HISTORICAL_ANALYSIS_ERROR, intent_record=intent_record, discovery=discovery,
        )
    raw = _parse_historical_worker_output(res.stdout)
    if raw is None:
        return _unsupported_result(
            candidate, file_path, func_name, "Historical sandbox worker produced malformed JSON output.",
            verdict=HistoricalFixVerdict.HISTORICAL_ANALYSIS_ERROR, intent_record=intent_record, discovery=discovery,
        )
    old_side, new_side = raw.get("old") or {}, raw.get("new") or {}
    for side_label, side in (("pre-fix", old_side), ("post-fix", new_side)):
        if side.get("import_error"):
            return _unsupported_result(
                candidate, file_path, func_name,
                f"Missing or broken historical dependency in {side_label} snapshot: {side['import_error']}",
                intent_record=intent_record, discovery=discovery,
            )
        if side.get("error"):
            return _unsupported_result(
                candidate, file_path, func_name, f"Historical {side_label} load error: {side['error']}",
                verdict=HistoricalFixVerdict.HISTORICAL_ANALYSIS_ERROR, intent_record=intent_record, discovery=discovery,
            )

    res_obj = _classify_historical_runs(
        discovery, candidate, file_path, func_name, cases,
        old_side.get("per_case") or [], new_side.get("per_case") or [],
        intent_record=intent_record, expected_oracle=expected_oracle,
        explicit_contract=bool(c_inputs or intent_contract is not None),
        unaffected_inputs=unaffected_inputs,
        redaction=redaction_policy or RedactionPolicy(),
    )
    if res_obj.classification in (HistoricalFixVerdict.FIX_NOT_CONFIRMED, HistoricalFixVerdict.UNVERIFIED_HISTORICAL_FIX):
        td_res = _try_changed_tests_result(
            discovery, candidate, file_path, func_name,
            intent_record=intent_record, sandbox=sb,
            repeat_runs=repeat_runs, timeout_s=max(timeout_s, 15.0),
            redaction=redaction_policy or RedactionPolicy(),
            unaffected_obs=res_obj.unaffected_observations,
        )
        if td_res is not None:
            return td_res
    return res_obj


def _try_changed_tests_result(
    discovery: HistoricalDiscoveryResult,
    candidate: HistoricalCandidate,
    file_path: str,
    func_name: str,
    *,
    intent_record: HistoricalIntentRecord | None,
    sandbox: OsSandbox,
    repeat_runs: int,
    timeout_s: float,
    redaction: RedactionPolicy,
    unaffected_obs: tuple[dict[str, Any], ...] = (),
    extra_limitations: tuple[str, ...] = (),
) -> HistoricalValidationResult | None:
    td = run_changed_tests_sandboxed(
        discovery, candidate, file_path, func_name,
        intent_record=intent_record, sandbox=sandbox,
        materialize_fn=_materialize_tree, repeat_runs=repeat_runs,
        timeout_s=timeout_s, redaction=redaction,
    )
    if not td or not (td.get("validated") or td.get("validated_crash_fix")):
        return None
    verdict = HistoricalFixVerdict.VALIDATED_HISTORICAL_FIX if discovery.history_complete else HistoricalFixVerdict.PARTIALLY_VALIDATED
    repro_in = {"test_files": td["test_files"], "test_names": td["test_names"]}
    is_crash_fix = bool(td.get("validated_crash_fix") and not td.get("validated"))
    exc_lbl = "UnhandledTestException" if is_crash_fix else "TestFailure"
    pre = (HistoricalExecutionObservation(candidate.selected_parent_sha or "", repro_in, False, None, exc_lbl, td["old_stderr"][:300], td["old_stdout"][:300], td["old_stderr"][:300], True),)
    post = (HistoricalExecutionObservation(candidate.commit_sha, repro_in, True, "PASS", None, None, td["new_stdout"][:300], td["new_stderr"][:300], True),)
    detail_mode = "raised unhandled runtime exception" if is_crash_fix else "failed"
    return HistoricalValidationResult(
        commit_sha=candidate.commit_sha, parent_sha=candidate.selected_parent_sha,
        file_path=file_path, func_name=func_name, classification=verdict,
        intent_record=intent_record, reproducer_inputs=repro_in,
        repro_script=f"pytest -q {' '.join(td['test_files'])}",
        pre_fix_observations=pre, post_fix_observations=post,
        unaffected_observations=unaffected_obs, contract_violated=True,
        additional_behavioural_changes=(), checked_unaffected_count=len(unaffected_obs),
        history_complete=discovery.history_complete, missing_objects=discovery.missing_objects,
        limitations=tuple(dict.fromkeys([*candidate.limitations, *extra_limitations])),
        evidence_summary=f"Changed commit test(s) {td['test_names'] or td['test_files']} {detail_mode} on pre-fix snapshot and passed on post-fix snapshot inside OsSandbox.",
    )


def _classify_historical_runs(
    discovery: HistoricalDiscoveryResult, candidate: HistoricalCandidate,
    file_path: str, func_name: str, cases: list[dict[str, Any]],
    old_per_case: list[list[dict[str, Any]]], new_per_case: list[list[dict[str, Any]]],
    *, intent_record: HistoricalIntentRecord | None,
    expected_oracle: Callable[[dict[str, Any], HistoricalExecutionObservation], bool] | None,
    explicit_contract: bool, unaffected_inputs: Sequence[dict[str, Any]],
    redaction: RedactionPolicy,
) -> HistoricalValidationResult:
    pre_obs, post_obs, unaf_obs = [], [], []
    divergent_cases, side_changes, nondet_notes = [], [], []
    unaffected_set = {json.dumps(dict(u), sort_keys=True) for u in unaffected_inputs}
    trigger_witness: dict[str, Any] | None = None
    trigger_replay: dict[str, Any] | None = None
    contract_violated: bool | None = None

    for item, o_runs, n_runs in zip(cases, old_per_case, new_per_case):
        inp = dict(item["inputs"])
        o0 = _to_obs(candidate.selected_parent_sha or "", inp, o_runs[0], redaction)
        n0 = _to_obs(candidate.commit_sha, inp, n_runs[0], redaction)
        pre_obs.append(o0)
        post_obs.append(n0)
        stab = classify_repeated_runs(o_runs, n_runs)
        if stab.stability in (StabilityClassification.UNSTABLE_OLD, StabilityClassification.UNSTABLE_NEW, StabilityClassification.BOTH_UNSTABLE):
            nondet_notes.append(f"{inp}: {stab.stability.value}")
            continue

        is_unaf = json.dumps(inp, sort_keys=True) in unaffected_set or item.get("origin") == "runtime_observed"
        if stab.diverged_between_versions:
            old_ok = _evaluate_oracle(expected_oracle, inp, o0)
            new_ok = _evaluate_oracle(expected_oracle, inp, n0)
            if expected_oracle is not None:
                is_defect = old_ok is False and new_ok is True
            else:
                is_defect = bool(explicit_contract and item.get("origin") == "explicit_contract" and n0.ok)
            if is_unaf and not is_defect:
                side_changes.append(redaction.redact_text(f"Unaffected input {inp} changed: {o0.return_repr or o0.exception_type} -> {n0.return_repr or n0.exception_type}"))
            elif trigger_witness is None:
                trigger_witness = inp
                trigger_replay = {
                    "old_value_repr": o0.return_repr, "new_value_repr": n0.return_repr,
                    "old_exception": redaction.redact_text(f"{o0.exception_type}: {o0.exception_msg}") if not o0.ok else None,
                    "new_exception": redaction.redact_text(f"{n0.exception_type}: {n0.exception_msg}") if not n0.ok else None,
                }
                if is_defect:
                    contract_violated = True
            divergent_cases.append(inp)
        else:
            if is_unaf or not unaffected_inputs:
                unaf_obs.append({
                    "inputs": redact_preserving_schema(inp, redaction),
                    "outcome": redaction.redact_text(n0.return_repr or f"{n0.exception_type}: {n0.exception_msg}"),
                })

    lims = [*candidate.limitations, *nondet_notes]
    if not discovery.history_complete:
        lims.append("Historical search was incomplete; missing Git objects exist.")

    skipped_unaf = bool(unaffected_inputs) and (len(unaf_obs) + len(side_changes) < len(unaffected_inputs))
    if nondet_notes and not divergent_cases:
        verdict = HistoricalFixVerdict.UNVERIFIED_HISTORICAL_FIX
        summary = f"Nondeterministic behaviour prevented reliable validation ({nondet_notes[0]})."
    elif not divergent_cases:
        verdict = HistoricalFixVerdict.FIX_NOT_CONFIRMED
        summary = f"Pre-fix and post-fix snapshots behaved identically across {len(pre_obs)} checked input(s)."
    elif contract_violated is not True:
        verdict = HistoricalFixVerdict.UNVERIFIED_HISTORICAL_FIX
        summary = "Pre-fix and post-fix snapshots diverged, but no explicit contract or expected-behaviour violation was established."
    elif side_changes or len(unaf_obs) == 0 or nondet_notes or skipped_unaf:
        verdict = HistoricalFixVerdict.PARTIALLY_VALIDATED
        if side_changes:
            reason = side_changes[0]
        elif nondet_notes:
            reason = f"Nondeterministic behaviour observed on other inputs ({nondet_notes[0]})."
        elif skipped_unaf:
            reason = "Not all requested unaffected baseline inputs were verified."
        else:
            reason = "No unaffected baseline inputs were checked to confirm preservation."
        summary = f"Pre-fix defect was corrected on witness {trigger_witness}, but validation is partial: {reason}"
    else:
        verdict = HistoricalFixVerdict.VALIDATED_HISTORICAL_FIX
        summary = (
            f"Pre-fix defect reproduced on {trigger_witness}, corrected in post-fix snapshot, "
            f"and {len(unaf_obs)} checked unaffected input(s) remained consistent (experimental evidence)."
        )

    redacted_witness = redact_preserving_schema(trigger_witness, redaction) if trigger_witness is not None else None
    repro_script = ""
    if trigger_witness and trigger_replay:
        raw_script = _build_repro_script(file_path, func_name, trigger_witness, trigger_replay)
        red_script = redaction.redact_text(raw_script)
        if red_script != raw_script or redacted_witness != trigger_witness:
            lims.append("Sensitive values were redacted from execution evidence; executable reproducer script was omitted to avoid misleading assertions.")
        else:
            repro_script = raw_script

    return HistoricalValidationResult(
        commit_sha=candidate.commit_sha, parent_sha=candidate.selected_parent_sha,
        file_path=file_path, func_name=func_name, classification=verdict,
        intent_record=intent_record, reproducer_inputs=redacted_witness, repro_script=repro_script,
        pre_fix_observations=tuple(pre_obs[:16]), post_fix_observations=tuple(post_obs[:16]),
        unaffected_observations=tuple(unaf_obs[:16]), contract_violated=contract_violated,
        additional_behavioural_changes=tuple(side_changes), checked_unaffected_count=len(unaf_obs),
        history_complete=discovery.history_complete, missing_objects=discovery.missing_objects,
        limitations=tuple(dict.fromkeys(lims)), evidence_summary=redaction.redact_text(summary),
    )
