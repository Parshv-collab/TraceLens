"""M2 regression and adversarial tests for Runtime & Security hardening (C01-C04)."""

from __future__ import annotations

import pathlib
import re
import tempfile

from tracelens.runtime.tracer import run_traced
from tracelens.security import RedactionPolicy, ResourceLimits


def test_c01_exception_str_raising_does_not_alter_program_or_disable_tracer() -> None:
    """C01: Custom exception whose __str__ raises must not crash tracer or alter target control flow."""
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "app.py").write_text(
            """
class BadStrError(Exception):
    def __str__(self):
        raise RuntimeError("str exploded")

def inner():
    raise BadStrError("secret_inner")

def after_catch():
    return 42

caught = False
try:
    inner()
except BadStrError:
    caught = True

res = after_catch()
assert caught and res == 42
""",
            encoding="utf-8",
        )
        rec = run_traced(td, entry="app.py")
        assert rec.complete is True
        assert rec.exit_status == 0
        assert ("app.py", "inner") in rec.functions_executed
        assert ("app.py", "after_catch") in rec.functions_executed
        assert len(rec.exceptions) == 1
        assert rec.exceptions[0]["type"] == "BadStrError"
        assert "__str__ raised RuntimeError" in rec.exceptions[0]["message"]


def test_c02_redaction_covers_quoted_dict_keys_and_nested_values() -> None:
    """C02: Secret redaction must scrub quoted dict/JSON keys like {'password': 'hunter2secret'}."""
    pol = RedactionPolicy()
    samples = [
        "{'password': 'hunter2secret'}",
        '{"password": "hunter2secret"}',
        '{"api_key": "live_key_987654"}',
        "{'db_password': 'my secret value'}",
        "{'auth_token': 'tok_abcdef12'}",
    ]
    for sample in samples:
        redacted = pol.redact_text(sample)
        assert "hunter2secret" not in redacted
        assert "live_key_987654" not in redacted
        assert "my secret value" not in redacted
        assert "tok_abcdef12" not in redacted
        assert pol.redacted_marker in redacted

    nested = {"outer": [{"password": "hunter2secret", "ok": "visible"}]}
    scrubbed = pol.redact_structure(nested)
    assert scrubbed["outer"][0]["password"] == pol.redacted_marker
    assert scrubbed["outer"][0]["ok"] == "visible"


def test_c02_c03_custom_secret_patterns_survive_child_process() -> None:
    """C03 + C02: User-provided secret_patterns must propagate to child tracer process."""
    base = RedactionPolicy()
    custom_pol = RedactionPolicy(
        secret_patterns=(
            *base.secret_patterns,
            re.compile(r"CUSTOM_CORP_KEY_[A-Z0-9]{6,}"),
        )
    )
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "app.py").write_text(
            """
def run():
    note = "using CUSTOM_CORP_KEY_XYZ98765"
    try:
        raise ValueError("failed with {'password': 'hunter2secret'} and CUSTOM_CORP_KEY_ABC12345")
    except ValueError:
        return len(note)

run()
""",
            encoding="utf-8",
        )
        rec = run_traced(td, entry="app.py", redaction=custom_pol)
        assert rec.complete is True
        assert rec.exit_status == 0
        assert len(rec.exceptions) == 1
        msg = rec.exceptions[0]["message"]
        assert "hunter2secret" not in msg
        assert "CUSTOM_CORP_KEY_ABC12345" not in msg
        assert "[REDACTED]" in msg

        # Also check var_snapshots
        all_var_text = repr(rec.var_snapshots)
        assert "CUSTOM_CORP_KEY_XYZ98765" not in all_var_text


def test_c04_timeout_persists_partial_trace_and_never_claims_complete() -> None:
    """C04: Child timeout must persist partial trace with complete=False and termination reason."""
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "slow.py").write_text(
            """
import time

def executed_before_hang():
    val = 123
    return val

executed_before_hang()
time.sleep(10)
""",
            encoding="utf-8",
        )
        rec = run_traced(td, entry="slow.py", limits=ResourceLimits(timeout_s=1.5))
        assert rec.timed_out is True
        assert rec.complete is False
        assert ("slow.py", "executed_before_hang") in rec.functions_executed
        assert "timed_out" in rec.missing_event_reasons
        assert "partial_trace_persisted" in rec.missing_event_reasons


def test_c04_abrupt_sigkill_preserves_periodic_partial_trace() -> None:
    """C04: Abrupt SIGKILL after periodic flush still preserves partial trace with complete=False."""
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "kill_self.py").write_text(
            """
import os
import signal
import time

def before_kill():
    return 99

before_kill()
time.sleep(0.45)
os.kill(os.getpid(), signal.SIGKILL)
""",
            encoding="utf-8",
        )
        rec = run_traced(td, entry="kill_self.py", limits=ResourceLimits(timeout_s=5.0))
        assert rec.complete is False
        assert rec.exit_status < 0
        assert ("kill_self.py", "before_kill") in rec.functions_executed
        assert "partial_trace_persisted" in rec.missing_event_reasons
