"""Sandboxed differential test-suite runner for Stage 5C historical validation."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tracelens.history_intel.bug_discovery import HistoricalCandidate, HistoricalDiscoveryResult
from tracelens.history_intel.intent_analyzer import HistoricalIntentKind, HistoricalIntentRecord
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.security import RedactionPolicy

_HIST_TEST_WORKER = r"""
import contextlib, io, json, os, sys

cfg = json.loads(sys.argv[1])
test_files = cfg['test_files']
test_names = [t.split('.')[-1] for t in cfg.get('test_names', []) if t and '<' not in t]
repeat_runs = max(1, int(cfg.get('repeat_runs', 2)))

def _stage_tree_fixtures(root, tmp_test_dir, rel_dir):
    import shutil
    cur = rel_dir
    while True:
        src_d = os.path.join(root, cur) if cur else root
        dst_d = os.path.join(tmp_test_dir, cur) if cur else tmp_test_dir
        for name in ('conftest.py', '__init__.py'):
            sp = os.path.join(src_d, name)
            if os.path.isfile(sp):
                os.makedirs(dst_d, exist_ok=True)
                shutil.copy2(sp, os.path.join(dst_d, name))
        if cur and os.path.isdir(src_d):
            for fname in os.listdir(src_d):
                sp = os.path.join(src_d, fname)
                if fname in ('__pycache__', '.pytest_cache') or fname.startswith('test'):
                    continue
                if os.path.isfile(sp):
                    os.makedirs(dst_d, exist_ok=True)
                    shutil.copy2(sp, os.path.join(dst_d, fname))
                elif os.path.isdir(sp):
                    # Copy test data/fixture directories from the post-fix tree.
                    dst_sub = os.path.join(dst_d, fname)
                    if os.path.exists(dst_sub):
                        shutil.rmtree(dst_sub)
                    shutil.copytree(sp, dst_sub, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        if not cur:
            break
        cur = os.path.dirname(cur)

def _classify(rc, stdout, stderr):
    text = (stdout or '') + '\n' + (stderr or '')
    lower = text.lower()
    if rc == 0:
        return 'pass'
    collection_markers = (
        'error collecting',
        'errors during collection',
        'error during collection',
        'error during setup',
        'error in ', '1 error', 'errors in ',
        'syntaxerror',
        'indentationerror',
        'modulenotfounderror',
        'no module named',
        'importerror',
        'fixturenotfound',
        'fixture did not yield',
    )
    if any(m in lower for m in collection_markers) or ('fixture' in lower and 'not found' in lower):
        return 'collection_error'
    if rc == 5 or 'collected 0 items' in lower or 'no tests ran' in lower:
        return 'no_tests_collected'
    if 'assertionerror' in lower or 'e   assert' in lower or 'failed (failures=' in lower or '\nfail:' in lower or lower.startswith('fail:'):
        return 'assertion_failure'
    exc_markers = (
        'zerodivisionerror:', 'keyerror:', 'indexerror:', 'attributeerror:',
        'typeerror:', 'valueerror:', 'runtimeerror:', 'lookuperror:',
        'arithmeticerror:', 'recursionerror:', 'nameerror:', 'failed (errors=',
    )
    if any(m in lower for m in exc_markers) or '\nerror:' in lower or lower.startswith('error:'):
        return 'unhandled_exception'
    return 'other_failure'

def _run_side(tree_subdir):
    import shutil
    root = os.path.join('/sandbox/snap', tree_subdir)
    new_root = os.path.join('/sandbox/snap', 'new_tree')
    src_dir = os.path.join(root, 'src')
    py_root = src_dir if os.path.isdir(src_dir) else root
    test_paths = []
    tmp_test_dir = os.path.join('/tmp', 'tl_hist_tests', tree_subdir)
    for tf in test_files:
        src_tp = os.path.join(new_root, tf)
        dst_tp = os.path.join(tmp_test_dir, tf)
        if os.path.isfile(src_tp):
            # Use the post-fix test suite and fixtures consistently on both sides;
            # only the target source tree changes.
            _stage_tree_fixtures(new_root, tmp_test_dir, os.path.dirname(tf))
            os.makedirs(os.path.dirname(dst_tp), exist_ok=True)
            shutil.copy2(src_tp, dst_tp)
            test_paths.append(dst_tp)
    if not test_paths:
        return {'error': 'No test files found in post-fix snapshot.'}
    runs = []
    for _ in range(repeat_runs):
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_fd)
            sys.path.insert(0, py_root)
            if py_root != root:
                sys.path.insert(1, root)
            os.chdir(root)
            ob, eb = io.StringIO(), io.StringIO()
            rc = 1
            try:
                import pytest
                args = ['-q', '--tb=short', f'--rootdir={tmp_test_dir}', *test_paths]
                if test_names:
                    args.extend(['-k', ' or '.join(test_names)])
                with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                    rc = int(pytest.main(args))
                if rc == 5 and test_names:
                    import unittest
                    ob2 = io.StringIO()
                    loader = unittest.TestLoader()
                    suite = unittest.TestSuite()
                    for tp in test_paths:
                        suite.addTests(loader.discover(os.path.dirname(tp), pattern=os.path.basename(tp)))
                    if suite.countTestCases() > 0:
                        with contextlib.redirect_stderr(eb):
                            res_u = unittest.TextTestRunner(stream=ob2, verbosity=1).run(suite)
                        ob = ob2
                        rc = 0 if res_u.wasSuccessful() else 1
            except ImportError:
                import unittest
                loader = unittest.TestLoader()
                suite = unittest.TestSuite()
                for tp in test_paths:
                    suite.addTests(loader.discover(os.path.dirname(tp), pattern=os.path.basename(tp)))
                with contextlib.redirect_stdout(ob), contextlib.redirect_stderr(eb):
                    res = unittest.TextTestRunner(stream=ob, verbosity=1).run(suite)
                    rc = 0 if res.wasSuccessful() else 1
            except BaseException as exc:
                eb.write(f'{type(exc).__qualname__}: {exc}\n')
                rc = 1
            out_text = ob.getvalue()
            err_text = eb.getvalue()
            payload = {
                'ok': rc == 0,
                'rc': rc,
                'outcome': _classify(rc, out_text, err_text),
                'stdout': out_text[-2000:],
                'stderr': err_text[-2000:],
            }
            os.write(w_fd, json.dumps(payload).encode('utf-8'))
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
        runs.append(json.loads(b''.join(chunks).decode('utf-8')))
    return {'runs': runs}

print(json.dumps({'old': _run_side('old_tree'), 'new': _run_side('new_tree')}))
"""


def _collect_test_targets(intent_record: HistoricalIntentRecord | None) -> tuple[list[str], list[str]]:
    if intent_record is None or not intent_record.test_specs:
        return [], []
    files = list(dict.fromkeys(sp.file_path for sp in intent_record.test_specs if sp.file_path))
    names = list(dict.fromkeys(sp.test_name for sp in intent_record.test_specs if sp.test_name and "<" not in sp.test_name))
    return files, names


def run_changed_tests_sandboxed(
    discovery: HistoricalDiscoveryResult,
    candidate: HistoricalCandidate,
    file_path: str,
    func_name: str,
    *,
    intent_record: HistoricalIntentRecord | None,
    sandbox: OsSandbox,
    materialize_fn: Any,
    repeat_runs: int = 2,
    timeout_s: float = 15.0,
    redaction: RedactionPolicy | None = None,
) -> dict[str, Any] | None:
    """Execute changed commit tests in OsSandbox against old_tree and new_tree."""
    if not sandbox.is_available():
        return None
    test_files, test_names = _collect_test_targets(intent_record)
    if not test_files:
        return None
    red = redaction or RedactionPolicy()
    payload = json.dumps({
        "test_files": test_files[:4],
        "test_names": test_names[:8],
        "repeat_runs": max(1, min(repeat_runs, 2)),
    })
    with tempfile.TemporaryDirectory(prefix="tracelens_hist_tests_") as snap_dir:
        materialize_fn(discovery.repo_root, candidate.selected_parent_sha, Path(snap_dir, "old_tree"))
        materialize_fn(discovery.repo_root, candidate.commit_sha, Path(snap_dir, "new_tree"))
        try:
            res = sandbox.run_python_script(
                _HIST_TEST_WORKER,
                script_args=(payload,),
                snapshot_dir=snap_dir,
                timeout_s=timeout_s,
            )
        except (SandboxUnavailableError, OSError, Exception):
            return None
    if res.returncode != 0 or not res.stdout.strip():
        return None
    data = json.loads(res.stdout.strip())
    old_runs = (data.get("old") or {}).get("runs") or []
    new_runs = (data.get("new") or {}).get("runs") or []
    if not old_runs or not new_runs:
        return None
    old_outs = [str(r.get("outcome") or ("pass" if r.get("ok") else "other_failure")) for r in old_runs]
    new_outs = [str(r.get("outcome") or ("pass" if r.get("ok") else "other_failure")) for r in new_runs]
    deterministic = len(set(old_outs)) == 1 and len(set(new_outs)) == 1
    old_outcome = old_outs[0] if deterministic else "nondeterministic"
    new_outcome = new_outs[0] if deterministic else "nondeterministic"
    old_fail = deterministic and old_outcome != "pass"
    old_assertion_fail = deterministic and old_outcome == "assertion_failure"
    old_unhandled_exc = deterministic and old_outcome == "unhandled_exception"
    new_pass = deterministic and new_outcome == "pass"
    has_doc_intent = intent_record is not None and intent_record.intent_kind == HistoricalIntentKind.DOCUMENTED_INTENT
    return {
        "test_files": test_files[:4],
        "test_names": test_names[:8],
        "deterministic": deterministic,
        "old_outcome": old_outcome,
        "new_outcome": new_outcome,
        "old_fail": old_fail,
        "old_assertion_failure": old_assertion_fail,
        "old_unhandled_exception": old_unhandled_exc,
        "new_pass": new_pass,
        "validated": bool(old_assertion_fail and new_pass and has_doc_intent),
        "validated_crash_fix": bool(old_unhandled_exc and new_pass and has_doc_intent),
        "old_stdout": red.redact_text(str(old_runs[0].get("stdout") or "")),
        "old_stderr": red.redact_text(str(old_runs[0].get("stderr") or "")),
        "new_stdout": red.redact_text(str(new_runs[0].get("stdout") or "")),
        "new_stderr": red.redact_text(str(new_runs[0].get("stderr") or "")),
    }
