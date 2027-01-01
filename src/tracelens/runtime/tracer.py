"""Isolated runtime observation via sys.settrace and threading.settrace.

Note: Subprocess execution with ResourceLimits provides process isolation and
resource bounds only (``isolation_only_not_security_sandbox``); it is NOT an
OS security sandbox against malicious code.
"""

from __future__ import annotations

import datetime
import functools
import hashlib
import json
import os
import pathlib
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import tracemalloc
from typing import Any

from tracelens.contracts import ExecutionRecord
from tracelens.security import (
    DEFAULT_SECRET_NAME_WORDS,
    DEFAULT_SECRET_PATTERNS,
    RedactionPolicy,
    ResourceLimits,
    build_provenance,
    make_posix_rlimit_preexec,
    safe_resolve_under,
)
from tracelens.source.discovery import SKIP_DIRS

SAFE_TYPES = (int, float, bool, str, type(None))
CONTAINER_TYPES = (list, tuple, dict, set)
ISOLATION_NOTE = "isolation_only_not_security_sandbox"


def _to_safe_structure(value: Any, max_items: int = 16, max_depth: int = 4, _depth: int = 0, _seen: set[int] | None = None) -> tuple[Any, bool]:
    """Convert exact primitive/container values into bounded, side-effect-free structures.

    Returns ``(converted_value, supported)``. Custom classes and unsupported objects
    return ``(None, False)`` at the top level or ``f'<{type_name}>'`` inside containers
    without invoking arbitrary user ``__repr__``.
    """
    t = type(value)
    if t in SAFE_TYPES:
        return value, True
    if t not in CONTAINER_TYPES:
        if _depth == 0:
            return None, False
        return f"<{t.__name__}>", True

    if _depth >= max_depth:
        return f"<{t.__name__}:max_depth>", True

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        return "[CYCLE]", True
    next_seen = seen | {obj_id}

    if t is dict:
        out_dict: dict[Any, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= max_items:
                out_dict["__truncated__"] = f"...(+{len(value) - max_items})"
                break
            sk = k if type(k) in SAFE_TYPES else f"<{type(k).__name__}>"
            sv, _ = _to_safe_structure(v, max_items=max_items, max_depth=max_depth, _depth=_depth + 1, _seen=next_seen)
            out_dict[sk] = sv
        return out_dict, True

    if t is list:
        out_list = [
            _to_safe_structure(item, max_items=max_items, max_depth=max_depth, _depth=_depth + 1, _seen=next_seen)[0]
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            out_list.append(f"...(+{len(value) - max_items})")
        return out_list, True

    if t is tuple:
        out_tuple = [
            _to_safe_structure(item, max_items=max_items, max_depth=max_depth, _depth=_depth + 1, _seen=next_seen)[0]
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            out_tuple.append(f"...(+{len(value) - max_items})")
        return tuple(out_tuple), True

    # set
    items_iter = list(value)
    out_set: set[Any] = set()
    for item in items_iter[:max_items]:
        sv, _ = _to_safe_structure(item, max_items=max_items, max_depth=max_depth, _depth=_depth + 1, _seen=next_seen)
        # Ensure hashability when adding to set (e.g., nested converted structures)
        try:
            hash(sv)
            out_set.add(sv)
        except TypeError:
            out_set.add(repr(sv))
    return out_set, True


def _json_safe(value: Any) -> Any:
    """Convert tuples/sets inside scrubbed structures into JSON-serializable lists/dicts."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {
            (k if isinstance(k, (str, int, float, bool)) or k is None else str(k)): _json_safe(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_json_safe(v) for v in value), key=str)
    return repr(value)


def _classify_runtime_type(value: Any) -> str:
    """Classify runtime value into TraceLens type observation labels."""
    if value is None:
        return "none"
    t = type(value)
    if t is bool:
        return "bool"
    if t is int:
        return "int"
    if t is float:
        return "float"
    if t is str:
        return "str"
    if t is list:
        if not value:
            return "list_empty"
        if all(type(item) is int for item in value):
            return "list_int"
        return "list"
    if t is tuple:
        if not value:
            return "tuple_empty"
        if all(type(item) is int for item in value):
            return "tuple_int"
        return "tuple"
    if t is dict:
        if not value:
            return "dict_empty"
        if all(type(k) is str and type(v) is int for k, v in value.items()):
            return "dict_str_int"
        return "dict"
    if t is set:
        if not value:
            return "set_empty"
        if all(type(item) is int for item in value):
            return "set_int"
        return "set"
    return t.__name__


def _safe_exception_message(exc: BaseException, pol: RedactionPolicy) -> str:
    """Safely stringify and redact an exception without ever raising into the tracer."""
    try:
        raw = str(exc)
    except BaseException as fmt_err:
        raw = f"<{type(exc).__name__}: __str__ raised {type(fmt_err).__name__}>"
    try:
        return pol.redact_text(raw)
    except BaseException:
        return f"<{type(exc).__name__}: redaction failed>"


def _format_snapshot_value(value: Any, policy: RedactionPolicy) -> str | None:
    """Build a bounded, redacted string representation for var_snapshots."""
    t = type(value)
    if t in SAFE_TYPES:
        return policy.redact_local("_val_", repr(value))
    if t in CONTAINER_TYPES:
        safe_struct, ok = _to_safe_structure(value)
        if not ok:
            return None
        scrubbed = policy.redact_structure(safe_struct, max_depth=4)
        rendered = repr(scrubbed)
        limit = max(policy.max_value_length, 160)
        if len(rendered) > limit:
            return rendered[:limit]
        return rendered
    return None


def _trace_child(
    project_dir: str,
    entry_path: str,
    trace_output_path: str,
    max_events: int,
    trace_threads: bool,
    argv: list[str],
    trace_lines: bool = False,
    max_transitions_per_fn: int = 50,
    policy: RedactionPolicy | None = None,
) -> None:
    root = os.path.realpath(project_dir)
    sys.path.insert(0, root)
    sys.argv = [entry_path, *argv]
    pol = policy or RedactionPolicy()

    trace_data: dict[str, Any] = {
        "functions_executed": [],
        "call_edges": [],
        "exceptions": [],
        "var_snapshots": [],
        "state_transitions": [],
        "type_observations": {},
        "threads_observed": 1,
        "duration_ms": None,
        "peak_memory_kb": None,
        "missing_event_reasons": [],
        "exit_status": 0,
        "complete": False,
        "interrupted": False,
        "truncated": False,
    }
    thread_local = threading.local()
    seen_thread_ids: set[int] = {threading.get_ident()}
    seen_vars: dict[tuple[str, str], list[dict[str, str]]] = {}
    max_snaps_per_fn = 16
    seen_types: dict[str, set[str]] = {}
    seen_exceptions: dict[int, tuple[BaseException, dict[str, Any]]] = {}
    prev_frame_locals: dict[int, dict[str, Any]] = {}
    fn_transition_counts: dict[tuple[str, str], int] = {}
    seen_functions_set: set[tuple[str, str]] = set()
    seen_edges_set: set[tuple[tuple[str, str], tuple[str, str]]] = set()
    lock = threading.RLock()
    event_cap_hit = False
    saw_dynamic_code = False
    terminated_reason: str | None = None
    t0 = time.perf_counter()

    def _snapshot_and_flush(
        *,
        partial: bool,
        termination_reason: str | None = None,
        from_signal: bool = False,
    ) -> None:
        acquired = lock.acquire(timeout=0.05) if from_signal else lock.acquire()
        try:
            all_snaps = [
                {"file": f, "func": fn, "vars": v}
                for (f, fn), snaps_list in list(seen_vars.items())
                for v in snaps_list
                if v
            ]
            cap_hit = event_cap_hit or (len(all_snaps) > max_events)
            truncated = bool(
                cap_hit
                or any(
                    len(trace_data[k]) >= max_events
                    for k in ("call_edges", "var_snapshots", "exceptions", "state_transitions")
                )
            )
            reasons: list[str] = []
            if truncated:
                reasons.append("event_cap_reached_truncated")
            if not trace_lines:
                reasons.append("line_tracing_disabled")
            if not trace_threads:
                reasons.append("thread_tracing_disabled")
            reasons.append("c_extension_frames_untraced")
            if saw_dynamic_code:
                reasons.append("dynamic_code_frames_skipped")
            if len(seen_thread_ids) > 1:
                reasons.append("multi_thread_interleaving_possible")
            if partial:
                reasons.append("partial_trace_persisted")
            if termination_reason and termination_reason not in reasons:
                reasons.append(termination_reason)

            peak_bytes = tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else 0
            payload = dict(trace_data)
            payload["functions_executed"] = list(trace_data["functions_executed"])
            payload["call_edges"] = list(trace_data["call_edges"])
            payload["exceptions"] = list(trace_data["exceptions"])
            payload["state_transitions"] = list(trace_data["state_transitions"])
            payload["var_snapshots"] = all_snaps[:max_events]
            payload["type_observations"] = {
                k: sorted(v) for k, v in sorted(seen_types.items())
            }
            payload["threads_observed"] = len(seen_thread_ids)
            payload["duration_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            payload["peak_memory_kb"] = int(peak_bytes // 1024)
            payload["truncated"] = truncated
            payload["partial_trace"] = bool(partial)
            if partial:
                payload["complete"] = False
            if termination_reason:
                payload["termination_reason"] = termination_reason
            payload["missing_event_reasons"] = reasons

            tmp_path = f"{trace_output_path}.tmp"
            pathlib.Path(tmp_path).write_text(json.dumps(payload), "utf-8")
            os.replace(tmp_path, trace_output_path)
        except OSError:
            pass
        finally:
            if acquired:
                lock.release()

    def _get_thread_stack() -> list[tuple[str, str]]:
        stack = getattr(thread_local, "call_stack", None)
        if stack is None:
            stack = []
            thread_local.call_stack = stack
        return stack

    @functools.lru_cache(None)
    def project_rel(filename: str) -> str | None:
        if filename.startswith("<"):
            return None
        full_path = os.path.realpath(filename)
        rel = os.path.relpath(full_path, root).replace(os.sep, "/") if (full_path == root or full_path.startswith(root + os.sep)) else ""
        if not rel:
            return None
        parents = rel.split("/")[:-1]
        if set(parents) & SKIP_DIRS:
            return None
        for i, part in enumerate(parents):
            if part.startswith(".") or pathlib.Path(root, *parents[: i + 1], "pyvenv.cfg").exists():
                return None
        return rel

    def _record_line_or_return_transitions(frame: Any, rel_path: str, func_name: str, tid: int, is_return: bool) -> None:
        nonlocal event_cap_hit
        fid = id(frame)
        prev_map = prev_frame_locals.get(fid, {})
        curr_map: dict[str, Any] = {}
        new_transitions: list[dict[str, Any]] = []

        for name, value in frame.f_locals.items():
            if name.startswith("__") or pol.is_sensitive_name(name):
                continue
            safe_val, ok = _to_safe_structure(value)
            if not ok:
                continue
            scrubbed = _json_safe(pol.redact_structure(safe_val, max_depth=4))
            curr_map[name] = scrubbed
            if name not in prev_map or prev_map[name] != scrubbed:
                new_transitions.append(
                    {
                        "file": rel_path,
                        "func": func_name,
                        "line": frame.f_lineno,
                        "thread_id": tid,
                        "var": name,
                        "old": prev_map.get(name),
                        "new": scrubbed,
                    }
                )

        if is_return:
            prev_frame_locals.pop(fid, None)
        else:
            prev_frame_locals[fid] = curr_map

        if new_transitions:
            fn_key = (rel_path, func_name)
            with lock:
                for tr in new_transitions:
                    if len(trace_data["state_transitions"]) >= max_events:
                        event_cap_hit = True
                        break
                    count = fn_transition_counts.get(fn_key, 0)
                    if count < max_transitions_per_fn:
                        trace_data["state_transitions"].append(tr)
                        fn_transition_counts[fn_key] = count + 1

    def trace_callback(frame: Any, event: str, argument: Any) -> Any:
        nonlocal event_cap_hit, saw_dynamic_code
        filename = frame.f_code.co_filename
        if filename.startswith("<") and not filename.startswith("<frozen"):
            saw_dynamic_code = True
        rel_path = project_rel(filename)
        if not rel_path:
            return None

        func_name = frame.f_code.co_name
        tid = threading.get_ident()

        if event == "call":
            stack = _get_thread_stack()
            caller = stack[-1] if stack else None
            stack.append((rel_path, func_name))
            frame.f_trace_lines = bool(trace_lines)
            if trace_lines:
                prev_frame_locals[id(frame)] = {}

            with lock:
                seen_thread_ids.add(tid)
                fn_pair = (rel_path, func_name)
                if fn_pair not in seen_functions_set:
                    if len(trace_data["functions_executed"]) < max_events:
                        seen_functions_set.add(fn_pair)
                        trace_data["functions_executed"].append([rel_path, func_name])
                    else:
                        event_cap_hit = True
                if caller is not None:
                    edge_key = (caller, fn_pair)
                    if edge_key not in seen_edges_set:
                        if len(trace_data["call_edges"]) < max_events:
                            seen_edges_set.add(edge_key)
                            trace_data["call_edges"].append([list(caller), [rel_path, func_name]])
                        else:
                            event_cap_hit = True

        elif event == "line":
            if trace_lines:
                with lock:
                    seen_thread_ids.add(tid)
                _record_line_or_return_transitions(frame, rel_path, func_name, tid, is_return=False)

        elif event == "return":
            if trace_lines:
                _record_line_or_return_transitions(frame, rel_path, func_name, tid, is_return=True)

            snaps: dict[str, str] = {}
            local_types: list[tuple[str, str]] = []
            for name, value in frame.f_locals.items():
                if name.startswith("__") or pol.is_sensitive_name(name):
                    continue
                t = type(value)
                if t not in SAFE_TYPES and t not in CONTAINER_TYPES:
                    continue
                t_label = _classify_runtime_type(value)
                local_types.append((f"{rel_path}:{func_name}.{name}", t_label))
                formatted = _format_snapshot_value(value, pol)
                if formatted is not None:
                    snaps[name] = formatted

            with lock:
                seen_thread_ids.add(tid)
                if snaps:
                    fn_snaps = seen_vars.setdefault((rel_path, func_name), [])
                    if snaps not in fn_snaps:
                        if len(fn_snaps) < max_snaps_per_fn:
                            fn_snaps.append(snaps)
                        else:
                            fn_snaps.pop(1)
                            fn_snaps.append(snaps)
                for type_key, t_label in local_types:
                    seen_types.setdefault(type_key, set()).add(t_label)

            stack = _get_thread_stack()
            if stack:
                stack.pop()

        elif event == "exception" and argument[0] is not SystemExit:
            with lock:
                seen_thread_ids.add(tid)
                exc_id = id(argument[1])
                if exc_id in seen_exceptions:
                    seen_exceptions[exc_id][1]["frames"].append(
                        f"{rel_path}:{frame.f_lineno}({func_name})"
                    )
                elif len(trace_data["exceptions"]) < max_events:
                    entry = {
                        "file": rel_path,
                        "func": func_name,
                        "line": frame.f_lineno,
                        "uncaught": False,
                        "type": getattr(argument[0], "__name__", "Exception"),
                        "message": _safe_exception_message(argument[1], pol),
                        "frames": [],
                    }
                    seen_exceptions[exc_id] = (argument[1], entry)
                    trace_data["exceptions"].append(entry)
                else:
                    event_cap_hit = True

        return trace_callback

    stop_flush_event = threading.Event()

    def _periodic_flusher() -> None:
        while not stop_flush_event.wait(0.2):
            _snapshot_and_flush(partial=True)

    flusher_thread = threading.Thread(target=_periodic_flusher, daemon=True)
    prev_sigterm_handler = None
    if threading.current_thread() is threading.main_thread():
        def _handle_sigterm(signum: int, frame: Any) -> None:
            nonlocal terminated_reason
            terminated_reason = "terminated_by_sigterm"
            _snapshot_and_flush(
                partial=True,
                termination_reason="terminated_by_sigterm",
                from_signal=True,
            )
            os._exit(143)

        try:
            prev_sigterm_handler = signal.signal(signal.SIGTERM, _handle_sigterm)
        except (ValueError, OSError):
            prev_sigterm_handler = None

    tracemalloc.start()
    flusher_thread.start()
    sys.settrace(trace_callback)
    if trace_threads:
        threading.settrace(trace_callback)
    try:
        runpy.run_path(entry_path, run_name="__main__")
        trace_data["complete"] = True
    except BaseException as exc:
        if id(exc) in seen_exceptions:
            seen_exceptions[id(exc)][1]["uncaught"] = True
        is_exit = isinstance(exc, SystemExit)
        is_int = isinstance(exc, KeyboardInterrupt)
        if not (is_exit or is_int):
            tb = exc.__traceback__
            while tb and project_rel(tb.tb_frame.f_code.co_filename) is None:
                tb = tb.tb_next
            traceback.print_exception(type(exc), exc, tb)
        if is_exit and isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
        exit_code = (
            (exc.code if isinstance(exc.code, int) else int(bool(exc.code)))
            if is_exit
            else (130 if is_int else 1)
        )
        trace_data.update(
            {
                "interrupted": is_int,
                "complete": (is_exit or not is_int) and terminated_reason is None,
                "exit_status": exit_code,
            }
        )
    finally:
        stop_flush_event.set()
        flusher_thread.join(timeout=0.5)
        if prev_sigterm_handler is not None:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm_handler)
            except (ValueError, OSError):
                pass
        if trace_threads:
            threading.settrace(None)
        sys.settrace(None)
        _snapshot_and_flush(
            partial=not bool(trace_data.get("complete", False)),
            termination_reason=terminated_reason,
        )
        tracemalloc.stop()


def run_traced(
    project_dir: str,
    entry: str | None = None,
    args: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
    interactive: bool = False,
    limits: ResourceLimits | None = None,
    redaction: RedactionPolicy | None = None,
    trace_threads: bool = True,
    fingerprint: str = "",
    trace_lines: bool = False,
    max_transitions_per_fn: int = 50,
    repo_root: str | None = None,
) -> ExecutionRecord:
    """Execute target project in an isolated child process and return an ExecutionRecord.

    Note: Subprocess execution with ResourceLimits provides process isolation and
    resource bounds only (``isolation_only_not_security_sandbox``); it is NOT an
    OS security sandbox.
    """
    lim = limits or ResourceLimits()
    pol = redaction or RedactionPolicy()
    if repo_root is not None:
        root = safe_resolve_under(repo_root, project_dir)
    else:
        root = os.path.realpath(project_dir)
    if not os.path.isdir(root):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")

    python_files = sorted(name for name in os.listdir(root) if name.endswith(".py"))
    default_entry = "main.py" if "main.py" in python_files else (python_files[0] if len(python_files) == 1 else "")
    target_entry = entry if entry is not None else default_entry
    if not target_entry:
        raise FileNotFoundError("Entry script not found (use --entry): main.py")

    entry_path = safe_resolve_under(root, target_entry)
    if not os.path.isfile(entry_path):
        raise FileNotFoundError(f"Entry script not found (use --entry): {entry or 'main.py'}")

    env_map = env_overrides or {}
    rel_entry = os.path.relpath(entry_path, root).replace(os.sep, "/")
    inputs = {
        "args": list(args or []),
        "python": sys.version.split()[0],
        "env_hashes": {k: hashlib.sha256(v.encode()).hexdigest()[:16] for k, v in sorted(env_map.items())},
    }
    prov = build_provenance(
        root,
        {
            "timeout_s": lim.timeout_s,
            "max_events": lim.max_events,
            "max_memory_mb": lim.max_memory_mb,
            "max_output_bytes": lim.max_output_bytes,
            "trace_lines": trace_lines,
            "trace_threads": trace_threads,
            "isolation": ISOLATION_NOTE,
        },
        inputs,
    )

    exit_status = -1
    stdout_sha256: str | None = None
    stderr_sha256: str | None = None
    complete = False
    truncated = False
    timed_out = False
    interrupted = False
    functions_executed: tuple[tuple[str, str], ...] = ()
    call_edges: tuple[tuple[tuple[str, str], tuple[str, str]], ...] = ()
    var_snapshots: tuple[dict[str, Any], ...] = ()
    exceptions: tuple[dict[str, Any], ...] = ()
    duration_ms: float | None = None
    peak_memory_kb: int | None = None
    threads_observed = 1
    missing_event_reasons: list[str] = []
    state_transitions: tuple[dict[str, Any], ...] = ()
    type_observations: dict[str, list[str]] = {}

    parent_t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="tl_") as temp_directory:
        trace_output_path = os.path.join(temp_directory, "trace.json")
        trace_config_path = os.path.join(temp_directory, "trace_config.json")
        pathlib.Path(trace_config_path).write_text(
            json.dumps(
                {
                    "trace_lines": bool(trace_lines),
                    "max_transitions_per_fn": int(max_transitions_per_fn),
                    "secret_name_words": list(pol.secret_name_words),
                    "secret_patterns": [
                        {"pattern": p.pattern, "flags": int(p.flags)}
                        for p in pol.secret_patterns
                    ],
                    "max_value_length": int(pol.max_value_length),
                    "redacted_marker": pol.redacted_marker,
                }
            ),
            "utf-8",
        )
        src_root = str(pathlib.Path(__file__).resolve().parents[2])
        pp_existing = env_map.get("PYTHONPATH", os.environ.get("PYTHONPATH", ""))
        pp = os.pathsep.join(p for p in (src_root, pp_existing) if p)
        environment = pol.sanitize_env(
            overrides={
                **env_map,
                "PYTHONPYCACHEPREFIX": temp_directory,
                "PYTHONPATH": pp,
                "TRACELENS_TRACE_CONFIG": trace_config_path,
            }
        )

        try:
            if getattr(sys, "frozen", False):
                cmd = [
                    sys.executable,
                    "--internal-trace-child",
                    root,
                    entry_path,
                    trace_output_path,
                    str(lim.max_events),
                    "1" if trace_threads else "0",
                    *(args or []),
                ]
            else:
                cmd = [
                    sys.executable,
                    "-B",
                    "-m",
                    "tracelens.runtime.tracer",
                    root,
                    entry_path,
                    trace_output_path,
                    str(lim.max_events),
                    "1" if trace_threads else "0",
                    *(args or []),
                ]
            if interactive:
                preexec = make_posix_rlimit_preexec(lim)
                process = subprocess.Popen(
                    cmd,
                    cwd=root,
                    env=environment,
                    start_new_session=True,
                    preexec_fn=preexec,
                )
                try:
                    try:
                        exit_status = process.wait(timeout=lim.timeout_s)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        missing_event_reasons.append("timed_out")
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except OSError:
                            process.terminate()
                        try:
                            process.wait(timeout=0.5)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                            except OSError:
                                process.kill()
                            try:
                                process.wait(timeout=0.5)
                            except subprocess.TimeoutExpired:
                                pass
                        exit_status = process.returncode if process.returncode is not None else -1
                except KeyboardInterrupt:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except OSError:
                        process.kill()
                    raise
                missing_event_reasons.append("interactive_tty_unhashed_stdio")
            else:
                preexec = make_posix_rlimit_preexec(lim)
                proc = subprocess.Popen(
                    cmd,
                    cwd=root,
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                    preexec_fn=preexec,
                )
                try:
                    stdout_txt, stderr_txt = proc.communicate(timeout=lim.timeout_s)
                    exit_status = proc.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    missing_event_reasons.append("timed_out")
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except OSError:
                        proc.terminate()
                    try:
                        stdout_txt, stderr_txt = proc.communicate(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            proc.kill()
                        try:
                            stdout_txt, stderr_txt = proc.communicate(timeout=0.5)
                        except subprocess.TimeoutExpired:
                            for pipe in (proc.stdout, proc.stderr):
                                if pipe is not None:
                                    pipe.close()
                            stdout_txt, stderr_txt = "", ""
                            missing_event_reasons.append("descendant_held_pipes_closed")
                    exit_status = proc.returncode if proc.returncode is not None else -1

                out_bytes = (stdout_txt or "").encode("utf-8", errors="replace")
                err_bytes = (stderr_txt or "").encode("utf-8", errors="replace")
                if len(out_bytes) > lim.max_output_bytes or len(err_bytes) > lim.max_output_bytes:
                    missing_event_reasons.append("output_cap_reached_truncated")
                stdout_sha256 = hashlib.sha256(out_bytes[: lim.max_output_bytes]).hexdigest()
                stderr_sha256 = hashlib.sha256(err_bytes[: lim.max_output_bytes]).hexdigest()
        except KeyboardInterrupt:
            interrupted = True
            missing_event_reasons.append("interrupted")
        except OSError:
            missing_event_reasons.append("trace_collection_failed")

        if os.path.isfile(trace_output_path):
            try:
                data = json.loads(pathlib.Path(trace_output_path).read_text("utf-8"))
                is_partial = (
                    bool(data.get("partial_trace", False))
                    or timed_out
                    or interrupted
                    or (exit_status < 0)
                )
                complete = False if is_partial else bool(data.get("complete", False))
                truncated = bool(data.get("truncated", False))
                interrupted = interrupted or bool(data.get("interrupted", False))
                if not timed_out and exit_status in (0, -1) and "exit_status" in data:
                    exit_status = int(data["exit_status"])
                functions_executed = tuple((x[0], x[1]) for x in data.get("functions_executed", []))
                call_edges = tuple(((e[0][0], e[0][1]), (e[1][0], e[1][1])) for e in data.get("call_edges", []))
                var_snapshots = tuple(data.get("var_snapshots", []))
                exceptions = tuple(data.get("exceptions", []))
                duration_ms = data.get("duration_ms")
                peak_memory_kb = data.get("peak_memory_kb")
                threads_observed = int(data.get("threads_observed", 1))
                for reason in data.get("missing_event_reasons", []):
                    if reason not in missing_event_reasons:
                        missing_event_reasons.append(reason)
                if is_partial and "partial_trace_persisted" not in missing_event_reasons:
                    missing_event_reasons.append("partial_trace_persisted")
                state_transitions = tuple(data.get("state_transitions", []))
                type_observations = {
                    str(k): list(v) for k, v in data.get("type_observations", {}).items()
                }
            except (json.JSONDecodeError, OSError, TypeError, ValueError):
                complete = False
                if "corrupted_partial_trace" not in missing_event_reasons:
                    missing_event_reasons.append("corrupted_partial_trace")

    if duration_ms is None:
        duration_ms = round((time.perf_counter() - parent_t0) * 1000.0, 3)

    if not trace_lines and "line_tracing_disabled" not in missing_event_reasons:
        missing_event_reasons.append("line_tracing_disabled")

    return ExecutionRecord(
        run_id="pending",
        timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        entry=rel_entry,
        mode="interactive_tty" if interactive else "non_interactive",
        fingerprint=fingerprint,
        exit_status=exit_status,
        complete=complete,
        truncated=truncated,
        timed_out=timed_out,
        interrupted=interrupted,
        stdout_sha256=stdout_sha256,
        stderr_sha256=stderr_sha256,
        inputs=inputs,
        functions_executed=functions_executed,
        call_edges=call_edges,
        var_snapshots=var_snapshots,
        exceptions=exceptions,
        provenance=prov,
        duration_ms=duration_ms,
        peak_memory_kb=peak_memory_kb,
        threads_observed=threads_observed,
        missing_event_reasons=tuple(missing_event_reasons),
        state_transitions=state_transitions,
        type_observations=type_observations,
    )


def _cli_trace_child_main(argv: list[str]) -> int:
    """Entrypoint for isolated child tracing (supports both python -m and frozen sidecar)."""
    cfg_path = os.environ.get("TRACELENS_TRACE_CONFIG")
    trace_lines_flag = False
    max_trans_fn = 50
    pol = RedactionPolicy()
    if cfg_path and os.path.isfile(cfg_path):
        try:
            cfg = json.loads(pathlib.Path(cfg_path).read_text("utf-8"))
            trace_lines_flag = bool(cfg.get("trace_lines", False))
            max_trans_fn = int(cfg.get("max_transitions_per_fn", 50))
            raw_patterns = cfg.get("secret_patterns")
            patterns_tuple: tuple[re.Pattern[str], ...] = DEFAULT_SECRET_PATTERNS
            if isinstance(raw_patterns, list):
                compiled_patterns: list[re.Pattern[str]] = []
                for item in raw_patterns:
                    try:
                        if isinstance(item, dict) and isinstance(item.get("pattern"), str):
                            compiled_patterns.append(
                                re.compile(item["pattern"], int(item.get("flags", 0)))
                            )
                        elif isinstance(item, str):
                            compiled_patterns.append(re.compile(item))
                    except re.error:
                        continue
                patterns_tuple = tuple(compiled_patterns)
            pol = RedactionPolicy(
                secret_name_words=tuple(cfg.get("secret_name_words", DEFAULT_SECRET_NAME_WORDS)),
                secret_patterns=patterns_tuple,
                max_value_length=int(cfg.get("max_value_length", 80)),
                redacted_marker=str(cfg.get("redacted_marker", "[REDACTED]")),
            )
        except (ValueError, OSError):
            pass

    _trace_child(
        argv[0],
        argv[1],
        argv[2],
        int(argv[3]),
        argv[4] == "1",
        argv[5:],
        trace_lines=trace_lines_flag,
        max_transitions_per_fn=max_trans_fn,
        policy=pol,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_trace_child_main(sys.argv[1:]))
