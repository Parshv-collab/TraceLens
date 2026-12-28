"""Security, redaction, path traversal, and provenance tests."""

import logging
import os
import pytest

from tracelens.logging_config import RedactingFilter
from tracelens.security import (
    RedactionPolicy,
    build_provenance,
    safe_resolve_under,
    sha256_json,
)
from tracelens.semantic.replay import replay_in_subprocess
from tracelens.source.git_scope import changed_lines


def test_redaction_policy_scrubs_secrets_and_env():
    pol = RedactionPolicy()
    assert pol.redact_local("api_key", "'secret123'") is None
    assert pol.redact_local("user_val", "'sk-abcdefghijklmnop1234'") == "'[REDACTED]'"
    assert "[REDACTED]" in pol.redact_text("Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl")

    fake_env = {"PATH": "/usr/bin", "AWS_SECRET_ACCESS_KEY": "supersecret", "OPENAI_API_KEY": "sk-123"}
    clean = pol.sanitize_env(base_env=fake_env, overrides={"CUSTOM": "1"})
    assert "PATH" in clean
    assert "CUSTOM" in clean
    assert "AWS_SECRET_ACCESS_KEY" not in clean
    assert "OPENAI_API_KEY" not in clean


def test_logging_redacting_filter():
    filt = RedactingFilter()
    rec = logging.LogRecord("tracelens", logging.INFO, "x.py", 1, "token=%s", ("ghp_1234567890abcdefghij",), None)
    assert filt.filter(rec) is True
    assert "ghp_" not in rec.getMessage()
    assert "[REDACTED]" in rec.getMessage()


def test_path_traversal_rejected(tmp_path):
    with pytest.raises(ValueError, match="escapes project root"):
        safe_resolve_under(str(tmp_path), "../../etc/passwd")


def test_git_flag_injection_rejected(tmp_path):
    with pytest.raises(RuntimeError, match="Invalid git ref"):
        changed_lines(str(tmp_path), base="--upload-pack=evil")


def test_replay_isolates_builtins():
    outcome = replay_in_subprocess("__import__('os').listdir('.')", "1", {})
    assert outcome.old_exception is not None
    assert "NameError" in outcome.old_exception


def test_provenance_and_deterministic_hash(tmp_path):
    p1 = build_provenance(str(tmp_path), {"a": 1}, {"b": 2})
    assert p1.schema_version == "1.0.0"
    assert sha256_json({"b": 2, "a": 1}) == sha256_json({"a": 1, "b": 2})
