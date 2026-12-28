# Security Hardening Report

## Hardening Implemented (M2–M3)

1. **Tracer Exception Resilience (`C01`)**:
   - `_safe_exception_message()` in `src/tracelens/runtime/tracer.py` catches `BaseException` from hostile/broken `__str__()` implementations and redaction errors, preventing tracer disablement or target control-flow alteration.
2. **Quoted-Key Secret Redaction (`C02`)**:
   - `DEFAULT_SECRET_PATTERNS` in `src/tracelens/security.py` now scrubs quoted dict/JSON keys (`{'password': 'hunter2secret'}`, `{"api_key": "..."}`) and prefixed/suffixed keys (`db_password`, `auth_token`) while avoiding false-positive redaction of `file:func:var` qualname identifiers.
3. **Child-Process Redaction Propagation (`C03`)**:
   - `run_traced()` serializes `RedactionPolicy.secret_patterns` (`pattern` + `flags`) into `trace_config.json` and reconstructs them in the child tracer process.
4. **Timeout & Forced-Termination Partial Trace Persistence (`C04`)**:
   - Atomic temp-file + `os.replace` flushing, `0.2s` periodic daemon flushing, `SIGTERM` handler, and `Popen` `terminate()` -> `kill()` escalation ensure partial traces are preserved with `complete=False` and explicit `partial_trace_persisted` / `corrupted_partial_trace` reasons.
5. **Non-Mutating Default Investigation (`D02`)**:
   - `investigate` defaults to `read_only=True`, preventing unexpected `.tracelens/` writes into untrusted/target repositories.

## Security Boundary Statement

Subprocess execution with `ResourceLimits` (`RLIMIT_AS`, `RLIMIT_CPU`, timeout, `stdin=DEVNULL`, `RedactionPolicy.sanitize_env`) provides **process isolation and resource bounds only** (`isolation_only_not_security_sandbox`); it is **not** an OS security sandbox against malicious code.

## Verification

- `tests/test_m2_runtime_security.py` (`5 passed`)
- `tests/test_security.py` (`6 passed`)
- `tests/test_security_v2.py` (`54 passed`)
- `tests/test_dept_c_runtime.py` (`8 passed`)
- `tests/test_dept_f_reporting.py` (`7 passed`)
