"""Adversarial and property-based security tests for Milestone M1."""

import copy
import json
import os

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tracelens.security import (
    ExecutionPolicy,
    RedactionPolicy,
    ResourceLimits,
    build_provenance,
    safe_resolve_under,
    validate_git_ref,
    validate_rel_path,
)


@pytest.mark.smoke
def test_redact_structure_scrubs_keys_and_values_without_mutating():
    pol = RedactionPolicy()
    original = {
        "user": "alice",
        "api_key": "plaintext-key-value",
        "nested": [
            {"token": "abc", "auth_header": "Bearer xyz"},
            ("ghp_1234567890abcdefghijklmnop", "ok"),
            {"sk-abcdefghijklmnop123456", "safe"},
        ],
        "meta": {
            "password": {"deep": "val"},
            "note": "password=mysecretval and AKIA1234567890ABCDEF",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.payload123.signature456",
            "raw_bytes": b"Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl",
        },
        "counts": (1, 2.5, True, None),
    }
    snapshot = copy.deepcopy(original)

    redacted = pol.redact_structure(original)

    # Original caller object must not be mutated
    assert original == snapshot

    assert redacted["user"] == "alice"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["nested"][0]["token"] == "[REDACTED]"
    assert redacted["nested"][0]["auth_header"] == "[REDACTED]"
    assert isinstance(redacted["nested"][1], tuple)
    assert redacted["nested"][1] == ("[REDACTED]", "ok")
    assert isinstance(redacted["nested"][2], set)
    assert redacted["nested"][2] == {"[REDACTED]", "safe"}
    assert redacted["meta"]["password"] == "[REDACTED]"
    assert "mysecretval" not in redacted["meta"]["note"]
    assert "AKIA1234567890ABCDEF" not in redacted["meta"]["note"]
    assert "eyJ" not in redacted["meta"]["jwt"]
    assert "eyJ" not in redacted["meta"]["raw_bytes"]
    assert redacted["counts"] == (1, 2.5, True, None)


def test_redact_structure_depth_and_cycle_safety():
    pol = RedactionPolicy()
    deep = {"a": {"b": {"c": {"d": "secret"}}}}
    bounded = pol.redact_structure(deep, max_depth=2)
    assert bounded["a"]["b"] == "[MAX_DEPTH]"

    cyclic_list: list = []
    cyclic_list.append(cyclic_list)
    res_list = pol.redact_structure(cyclic_list)
    assert res_list == ["[CYCLE]"]

    cyclic_dict: dict = {}
    cyclic_dict["self"] = cyclic_dict
    cyclic_dict["secret"] = "leak"
    res_dict = pol.redact_structure(cyclic_dict)
    assert res_dict["self"] == "[CYCLE]"
    assert res_dict["secret"] == "[REDACTED]"


@given(
    secret_key=st.sampled_from(["token", "secret", "password", "api_key", "auth", "credential", "private_key"]),
    secret_val=st.text(min_size=6, max_size=30, alphabet=st.characters(min_codepoint=33, max_codepoint=126)),
    prefix=st.text(min_size=0, max_size=10, alphabet=st.characters(whitelist_categories=("Ll",))),
)
def test_redact_structure_property_never_leaks_sensitive_values(secret_key, secret_val, prefix):
    pol = RedactionPolicy()
    payload = {
        "safe": "hello",
        f"{prefix}_{secret_key}": secret_val,
        "list_tokens": ["sk-AbCdEfGhIjKlMnOpQrStUv", "ghp_1234567890123456789012"],
    }
    cleaned = pol.redact_structure(payload)
    assert cleaned[f"{prefix}_{secret_key}"] == "[REDACTED]"
    serialized = json.dumps(cleaned)
    assert "sk-AbCdEfGhIjKlMnOpQrStUv" not in serialized
    assert "ghp_1234567890123456789012" not in serialized


@pytest.mark.parametrize(
    "valid_ref",
    [
        "HEAD",
        "HEAD~1",
        "HEAD~10",
        "HEAD^",
        "HEAD^2",
        "main",
        "refs/heads/main",
        "refs/tags/v1.0.0",
        "feature/dept-a_1.2",
        "c727cc5",
    ],
)
def test_validate_git_ref_accepts_valid(valid_ref):
    assert validate_git_ref(valid_ref) == valid_ref


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "-bad",
        "--upload-pack=evil",
        "HEAD\x00main",
        "main branch",
        "main\n--flag",
        "main\tfoo",
        "a\x07b",
        "a..b",
        "HEAD~1..HEAD",
        "HEAD@{0}",
        "HEAD:src/app.py",
        "foo\\bar",
        "foo*bar",
        "foo?bar",
        "foo[0]",
        "/main",
        "main/",
        "refs//heads/main",
        "main.lock",
        "main.",
        "@",
    ],
)
def test_validate_git_ref_rejects_adversarial(bad_ref):
    with pytest.raises(ValueError, match="Invalid git ref"):
        validate_git_ref(bad_ref)


@given(
    bad_char=st.sampled_from([" ", "\n", "\t", "\x00", "\x1b", ":", "\\", "*", "?", "["]),
    left=st.text(min_size=1, max_size=8, alphabet="abcdef012345"),
    right=st.text(min_size=1, max_size=8, alphabet="abcdef012345"),
)
def test_validate_git_ref_property_rejects_forbidden_chars(bad_char, left, right):
    with pytest.raises(ValueError, match="Invalid git ref"):
        validate_git_ref(f"{left}{bad_char}{right}")


@pytest.mark.parametrize("valid_rel", ["app.py", "src/tracelens/security.py", ".", "a/b_c/d.txt"])
def test_validate_rel_path_accepts_valid(valid_rel):
    assert validate_rel_path(valid_rel) == valid_rel


@pytest.mark.parametrize(
    "bad_rel",
    [
        "",
        "/etc/passwd",
        "\\Windows\\System32",
        "C:\\temp\\a.py",
        "C:/temp/a.py",
        "..",
        "../secret.py",
        "src/../../etc/passwd",
        "src\\..\\secret.py",
        "src/a\x00b.py",
        "src/a\nb.py",
        "src/a\x1fb.py",
    ],
)
def test_validate_rel_path_rejects_adversarial(bad_rel):
    with pytest.raises(ValueError, match="Invalid relative path"):
        validate_rel_path(bad_rel)


def test_safe_resolve_under_rejects_external_symlinks_and_allows_internal(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")

    inside_file = proj / "ok.py"
    inside_file.write_text("x = 1\n", encoding="utf-8")

    ext_link = proj / "ext_link.txt"
    os.symlink(secret, ext_link)

    dangling_ext_link = proj / "dangling_ext.txt"
    os.symlink(outside / "nonexistent.txt", dangling_ext_link)

    int_link = proj / "int_link.py"
    os.symlink(inside_file, int_link)

    with pytest.raises(ValueError, match="escapes project root"):
        safe_resolve_under(str(proj), "ext_link.txt")

    with pytest.raises(ValueError, match="escapes project root"):
        safe_resolve_under(str(proj), "dangling_ext.txt")

    with pytest.raises(ValueError, match="NUL"):
        safe_resolve_under(str(proj), "ok\x00.py")

    resolved = safe_resolve_under(str(proj), "int_link.py")
    assert resolved == os.path.realpath(inside_file)


def test_execution_policy_defaults_and_sandbox_invariant(tmp_path):
    policy = ExecutionPolicy()
    assert policy.allow_execution is False
    assert policy.allow_runtime_tracing is False
    assert policy.allow_mutation_execution is False
    assert policy.allow_replay_builtins is False
    assert policy.sandbox_claim == "isolation_only_not_security_sandbox"
    assert isinstance(policy.limits, ResourceLimits)

    with pytest.raises(ValueError, match="isolation_only_not_security_sandbox"):
        ExecutionPolicy(sandbox_claim="full_security_sandbox")

    prov = build_provenance(str(tmp_path))
    assert prov.schema_version == "1.0.0"
