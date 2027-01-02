"""In-sandbox batched coordinator script for Stage 3.1 isolated caller waves."""

from __future__ import annotations

from tracelens.impact.propagation_compare import CHILD_TYPED_ENCODER_SRC
from tracelens.semantic.state_snapshot import STATE_SNAPSHOT_WORKER_SRC

_COORDINATOR_HEADER_SRC = r"""
import contextlib, copy, ctypes, errno, importlib, inspect, io, itertools, json, math, os, resource, selectors, signal, struct, sys, time, warnings
"""

_COORDINATOR_BODY_SRC = r"""
_BLOCKED_AUDIT_EVENTS = frozenset({
    'os.fork', 'os.forkpty', 'os.system', 'os.posix_spawn', 'os.setsid', 'os.setpgid', 'subprocess.Popen', 'pty.spawn',
})

def _enable_subreaper():
    try:
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        return libc.prctl(36, 1, 0, 0, 0) == 0
    except BaseException:
        return False

def _purge_tree(root_dir):
    if not os.path.isdir(root_dir):
        return True
    ok = True
    for name in os.listdir(root_dir):
        full = os.path.join(root_dir, name)
        try:
            if os.path.islink(full) or not os.path.isdir(full):
                try:
                    os.chmod(full, 0o700)
                except OSError:
                    pass
                os.unlink(full)
            else:
                try:
                    os.chmod(full, 0o700)
                except OSError:
                    pass
                if not _purge_tree(full):
                    ok = False
                os.rmdir(full)
        except OSError:
            ok = False
    try:
        return ok and (len(os.listdir(root_dir)) == 0)
    except OSError:
        return False

def _wipe_writable_areas():
    return _purge_tree('/sandbox/work') and _purge_tree('/tmp') and _purge_tree('/dev/shm')

def _drain_and_check_orphans():
    saw_orphan = False
    for _ in range(6):
        try:
            while True:
                rp, _ = os.waitpid(-1, os.WNOHANG)
                if rp > 0:
                    saw_orphan = True
                    continue
                break
        except ChildProcessError:
            return saw_orphan
        time.sleep(0.002)
    return True

def _encode_exc(exc):
    cls = type(exc)
    mod_n = getattr(cls, '__module__', '') or ''
    exc_type = f'{mod_n}.{cls.__qualname__}' if mod_n else cls.__qualname__
    raw_items = list(getattr(exc, 'args', ()))
    edict = getattr(exc, '__dict__', None)
    if isinstance(edict, dict) and edict:
        raw_items.append(edict)
    arg_encs, args_ok = [], True
    for a in raw_items:
        sub = _encode_typed(a)
        if not sub['serializable']:
            args_ok = False
            arg_encs.append({'t': 'unserializable', 'value_type': sub.get('value_type', 'object')})
        else:
            arg_encs.append(sub['data'])
    return {'exc_type': exc_type, 'exc_short': cls.__qualname__, 'args_serializable': args_ok, 'exc_args': arg_encs}

def _build_instance_from_bp(mod, cls_obj, bp):
    if bp.get('factory_name'):
        fn_bp = bp['factory_name']
        fm_bp = bp.get('factory_module')
        if hasattr(mod, fn_bp):
            fmod = mod
        elif fm_bp:
            fmod = importlib.import_module(fm_bp)
        else:
            fmod = mod
        inst = getattr(fmod, fn_bp)()
    else:
        inst = cls_obj(**copy.deepcopy(bp.get('init_kwargs') or {}))
    for ak, av in (bp.get('attr_seeds') or {}).items():
        if str(ak).isidentifier() and not hasattr(inst, ak):
            setattr(inst, ak, copy.deepcopy(av))
    return inst

def _resolve_target_callable(mod, owner_cls, fn_name, method_kind, blueprint=None):
    if method_kind == 'instance' and not blueprint:
        raise TypeError(f'Unsupported instance method {owner_cls}.{fn_name}')
    obj = mod
    if owner_cls:
        for part in owner_cls.split('.'):
            obj = getattr(obj, part)
    if blueprint and method_kind in ('instance', 'property'):
        obj = _build_instance_from_bp(mod, obj, blueprint)
    desc = inspect.getattr_static(type(obj) if not inspect.isclass(obj) else obj, fn_name, None) if owner_cls else None
    if isinstance(desc, property):
        return lambda _o=obj, _n=fn_name: getattr(_o, _n)
    fn = getattr(obj, fn_name)
    if not callable(fn):
        raise TypeError(f'Resolved target {fn_name} is not callable')
    return fn

def _run_child_side(snap_root, job_work_dir, job, per_side_timeout, max_mem_mb, max_out_bytes, side_name='new'):
    os.setpgid(0, 0)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        if devnull != fd:
            os.dup2(devnull, fd)
    if devnull > 2:
        os.close(devnull)
    os.environ.clear()
    os.environ.update({
        'PATH': '/usr/bin:/bin', 'HOME': job_work_dir, 'TMPDIR': job_work_dir,
        'TEMP': job_work_dir, 'TMP': job_work_dir, 'PYTHONDONTWRITEBYTECODE': '1',
        'PYTHONNOUSERSITE': '1', 'PYTHONPATH': snap_root,
    })
    os.chdir(job_work_dir)
    try:
        if max_mem_mb and max_mem_mb > 0:
            lim_b = int(max_mem_mb) * 1024 * 1024
            s_as, h_as = resource.getrlimit(resource.RLIMIT_AS)
            nh = lim_b if h_as == resource.RLIM_INFINITY else min(h_as, lim_b)
            resource.setrlimit(resource.RLIMIT_AS, (min(lim_b, nh), nh))
        cpu_lim = max(1, int(math.ceil(per_side_timeout)) + 1)
        s_cpu, h_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        nh_c = cpu_lim if h_cpu == resource.RLIM_INFINITY else min(h_cpu, cpu_lim)
        resource.setrlimit(resource.RLIMIT_CPU, (min(cpu_lim, nh_c), nh_c))
    except (ValueError, OSError):
        pass
    def _audit(ev, _args):
        if ev in _BLOCKED_AUDIT_EVENTS:
            raise PermissionError(f'Blocked spawn event {ev}')
    sys.addaudithook(_audit)
    sys.path.insert(0, snap_root)
    importlib.invalidate_caches()
    targets = set(job['trace_targets'])
    invoked = {'hit': False}
    def _prof(frame, event, _arg):
        if event == 'call' and frame.f_code.co_name in targets:
            invoked['hit'] = True
    mod_n = job.get('old_mod_name', job['mod_name']) if side_name == 'old' else job['mod_name']
    fn_n = job.get('old_caller_short', job['caller_short']) if side_name == 'old' else job['caller_short']
    cls_n = job.get('old_owner_class', job.get('owner_class', '')) if side_name == 'old' else job.get('owner_class', '')
    m_kind = job.get('old_method_kind', job.get('method_kind', '')) if side_name == 'old' else job.get('method_kind', '')
    bp = job.get('old_blueprint', job.get('blueprint')) if side_name == 'old' else job.get('blueprint')
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            mod = importlib.import_module(mod_n)
            fn = _resolve_target_callable(mod, cls_n, fn_n, m_kind, blueprint=bp)
    except BaseException as exc:
        out = {'ok': False, 'dispatch_error': True, 'invoked': False, **_encode_exc(exc)}
        raw = json.dumps(out, separators=(',', ':')).encode('utf-8') + b'\n'
        return raw if len(raw) <= max_out_bytes else json.dumps({'ok': False, 'dispatch_error': True, 'invoked': False, 'overflow': True}).encode('utf-8') + b'\n'
    try:
        call_inputs = copy.deepcopy(job['inputs'])
        mut_b = {k: v for k, v in call_inputs.items() if type(v) in (list, dict, set)}
        args_b_snap, args_b_inc = _ss_snapshot_mapping(mut_b, max_items=64)
        glob_b_snap, glob_b_inc = _ss_capture_globals(mod, max_items=64)
        warn_list = []
        with warnings.catch_warnings(record=True) as wlog:
            warnings.simplefilter('always')
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                sys.setprofile(_prof)
                try:
                    res = fn(**call_inputs)
                    if inspect.iscoroutine(res):
                        import asyncio
                        res = asyncio.run(res)
                    elif inspect.isgenerator(res) or (hasattr(res, '__next__') and hasattr(res, '__iter__') and not isinstance(res, io.IOBase)):
                        res = list(itertools.islice(res, 32))
                finally:
                    sys.setprofile(None)
            warn_list = [[getattr(w.category, '__name__', 'Warning'), str(w.message)] for w in wlog]
        mut_a = {k: v for k, v in call_inputs.items() if type(v) in (list, dict, set)}
        args_a_snap, args_a_inc = _ss_snapshot_mapping(mut_a, max_items=64)
        glob_a_snap, glob_a_inc = _ss_capture_globals(mod, max_items=64)
        mut_args, inc_arg_k = _ss_diff_maps(args_b_snap, args_a_snap, args_b_inc, args_a_inc)
        glob_diff, inc_glob_k = _ss_diff_maps(glob_b_snap, glob_a_snap, glob_b_inc, glob_a_inc)
        enc = _encode_typed(res)
        if enc['serializable']:
            out = {
                'ok': True, 'invoked': invoked['hit'], 'serializable': True, 'data': enc['data'],
                'warnings': warn_list, 'mutated_args': mut_args, 'global_state_diff': glob_diff,
                'state_incomplete': bool(inc_arg_k or inc_glob_k), 'state_incomplete_keys': sorted(set(inc_arg_k) | set(inc_glob_k)),
            }
        else:
            out = {
                'ok': True, 'invoked': invoked['hit'], 'serializable': False, 'value_type': enc.get('value_type', 'object'),
                'warnings': warn_list, 'mutated_args': mut_args, 'global_state_diff': glob_diff,
                'state_incomplete': True, 'state_incomplete_keys': sorted(set(inc_arg_k) | set(inc_glob_k)),
            }
    except BaseException as exc:
        out = {'ok': False, 'invoked': invoked['hit'], **_encode_exc(exc)}
    raw = json.dumps(out, separators=(',', ':')).encode('utf-8') + b'\n'
    if len(raw) > max_out_bytes:
        raw = json.dumps({'ok': False, 'invoked': invoked['hit'], 'overflow': True}).encode('utf-8') + b'\n'
    return raw

def _exec_isolated_side(idx, side_name, snap_root, job, cfg):
    work_sub = f'/sandbox/work/j_{idx}_{side_name}'
    os.makedirs(work_sub, mode=0o700, exist_ok=True)
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        raw = b''
        try:
            raw = _run_child_side(snap_root, work_sub, job, cfg['per_side_timeout_s'], cfg['max_memory_mb'], cfg['max_output_bytes'], side_name)
        except BaseException:
            os._exit(2)
        view = memoryview(raw)
        while view:
            written = os.write(w_fd, view)
            view = view[written:]
        os.close(w_fd)
        os._exit(0)
    os.close(w_fd)
    try:
        os.setpgid(pid, pid)
    except OSError:
        pass
    chunks, total_b, overflow, timed_out = [], 0, False, False
    sel = selectors.DefaultSelector()
    sel.register(r_fd, selectors.EVENT_READ)
    deadline = time.monotonic() + float(cfg['per_side_timeout_s'])
    max_b = int(cfg['max_output_bytes'])
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            if not sel.select(timeout=min(0.1, rem)):
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue
            buf = os.read(r_fd, 65536)
            if not buf:
                break
            nl = buf.find(b'\n')
            part = buf[:nl] if nl != -1 else buf
            total_b += len(part)
            if total_b > max_b:
                overflow = True
                break
            chunks.append(part)
            if nl != -1:
                break
    finally:
        sel.close()
        try:
            os.close(r_fd)
        except OSError:
            pass
    reaped, status = False, 0
    if not timed_out and not overflow:
        for _ in range(25):
            rp, st = os.waitpid(pid, os.WNOHANG)
            if rp == pid:
                reaped, status = True, st
                break
            time.sleep(0.002)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if not reaped:
        _, status = os.waitpid(pid, 0)
    orphans = _drain_and_check_orphans()
    clean_fs = _wipe_writable_areas()
    abnormal = timed_out or overflow or orphans or (not clean_fs) or (not os.WIFEXITED(status)) or (os.WEXITSTATUS(status) != 0)
    if orphans:
        return None, 'Detached orphan descendant detected.', True
    if timed_out:
        return None, 'Caller execution timed out.', True
    if overflow:
        return None, 'Caller output exceeded size limit.', True
    if abnormal:
        reason = 'Detached orphan descendant detected.' if orphans else ('Workspace cleanup failed.' if not clean_fs else f'Sandbox child crashed cleanly (wait_status={status}).')
        return None, reason, True
    try:
        parsed = json.loads(b''.join(chunks).decode('utf-8'))
    except Exception:
        return None, 'Invalid worker JSON output.', True
    if parsed.get('overflow'):
        return None, 'Caller serialized payload exceeded size limit.', True
    return parsed, None, False

def _main():
    cfg = json.loads(sys.argv[1])
    if not _enable_subreaper():
        print(json.dumps({'job_id': '__init__', 'worker_error': 'PR_SET_CHILD_SUBREAPER unavailable.'}), flush=True)
        return
    if not _wipe_writable_areas():
        print(json.dumps({'job_id': '__init__', 'worker_error': 'Initial writable cleanup failed.'}), flush=True)
        return
    for idx, job in enumerate(cfg['jobs']):
        r_old, err_o, taint_o = _exec_isolated_side(idx, 'old', '/sandbox/snap/old', job, cfg)
        if taint_o or r_old is None:
            print(json.dumps({'job_id': job['job_id'], 'worker_error': err_o or 'Old side failed.', 'tainted': True}), flush=True)
            return
        r_new, err_n, taint_n = _exec_isolated_side(idx, 'new', '/sandbox/snap/new', job, cfg)
        if taint_n or r_new is None:
            print(json.dumps({'job_id': job['job_id'], 'worker_error': err_n or 'New side failed.', 'tainted': True}), flush=True)
            return
        print(json.dumps({'job_id': job['job_id'], 'old': r_old, 'new': r_new, 'tainted': False}), flush=True)

_main()
"""


def build_batch_coordinator_script() -> str:
    """Return the self-contained stdlib coordinator script executed inside OsSandbox."""
    return f"{_COORDINATOR_HEADER_SRC}\n{CHILD_TYPED_ENCODER_SRC}\n{STATE_SNAPSHOT_WORKER_SRC}\n{_COORDINATOR_BODY_SRC}"
