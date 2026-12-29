"""Regression tests for dropped exceptions, AnnAssign/AugAssign shortcuts, and secret text redaction."""

from __future__ import annotations

import pytest

from tracelens.contracts import VerdictStatus
from tracelens.security import RedactionPolicy
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.semantic.function_lift import UnsupportedFunctionError, compare_functions, lift_function


def test_overwritten_raising_assign_does_not_reduce_to_equivalent() -> None:
    """y = 1 // x; y = 0; return y raises on x=0 and must not be EQUIVALENT to return 0."""
    old_src = "def f(x):\n    y = 1 // x\n    y = 0\n    return y\n"
    new_src = "def f(x):\n    return 0\n"

    with pytest.raises(UnsupportedFunctionError):
        lift_function(old_src)

    cfg_verdict = compare_functions_cfg(old_src, new_src)
    assert cfg_verdict.status == VerdictStatus.DIFFERENT
    assert cfg_verdict.verified_witness == {"x": 0}

    fn_verdict = compare_functions(old_src, new_src)
    assert fn_verdict.status == VerdictStatus.DIFFERENT
    assert fn_verdict.verified_witness == {"x": 0}


def test_ann_assign_and_aug_assign_raising_rhs_do_not_shortcut_to_equivalent() -> None:
    """Annotated and augmented assignments with raising RHS must not bypass exception checks."""
    ann_old = "def f(x):\n    y: int = 1 // x\n    return x\n"
    ann_new = "def f(x):\n    return x\n"

    ann_cfg = compare_functions_cfg(ann_old, ann_new)
    assert ann_cfg.status == VerdictStatus.DIFFERENT
    assert ann_cfg.verified_witness == {"x": 0}

    aug_old = "def f(x):\n    y = 1\n    y += 1 // x\n    return x\n"
    aug_new = "def f(x):\n    return x\n"

    aug_cfg = compare_functions_cfg(aug_old, aug_new)
    assert aug_cfg.status == VerdictStatus.DIFFERENT
    assert aug_cfg.verified_witness == {"x": 0}

    aug_op_old = "def f(x):\n    y = 1\n    y //= x\n    return x\n"
    aug_op_cfg = compare_functions_cfg(aug_op_old, aug_new)
    assert aug_op_cfg.status == VerdictStatus.DIFFERENT
    assert aug_op_cfg.verified_witness == {"x": 0}


@pytest.mark.parametrize(
    ("key", "secret_val"),
    [
        ("password", "sup3r_s3cr3t_pw"),
        ("private_key", "rsa_private_key_val_99"),
        ("credential", "cred_secret_value_42"),
        ("auth", "auth_secret_token_77"),
        ("passphrase", "my_long_passphrase_123"),
    ],
)
def test_redact_text_redacts_all_sensitive_dict_keys(key: str, secret_val: str) -> None:
    """Text redaction must mask values for private_key, credential, auth, passphrase, and password."""
    pol = RedactionPolicy()
    sample = f"config = {{'{key}': '{secret_val}'}}"
    redacted = pol.redact_text(sample)
    assert secret_val not in redacted
    assert "[REDACTED]" in redacted
