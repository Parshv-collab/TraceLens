"""Repeated-execution nondeterminism detection and classification for Tier 2 analysis."""

from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any


class StabilityClassification(str, Enum):
    """Experimental stability across repeated sandboxed runs (never formal proof)."""

    STABLE_EQUAL = "stable_equal"
    STABLE_DIFFERENT = "stable_different"
    UNSTABLE_OLD = "unstable_old"
    UNSTABLE_NEW = "unstable_new"
    BOTH_UNSTABLE = "both_unstable"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class RepeatedRunObservation:
    """Bounded experimental summary across `repeat_runs` invocations of old and new."""

    stability: StabilityClassification
    repeat_runs: int
    old_consistent: bool
    new_consistent: bool
    diverged_between_versions: bool
    old_distinct_count: int
    new_distinct_count: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "stability": self.stability.value,
            "repeat_runs": self.repeat_runs,
            "old_consistent": self.old_consistent,
            "new_consistent": self.new_consistent,
            "diverged_between_versions": self.diverged_between_versions,
            "old_distinct_count": self.old_distinct_count,
            "new_distinct_count": self.new_distinct_count,
            "detail": self.detail,
        }


def _canonical_value_token(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, str)):
        return [type(val).__name__, val]
    if isinstance(val, float):
        if math.isnan(val):
            return ["float_nan"]
        return ["float_bits", struct.pack("!d", val).hex()]
    if isinstance(val, (list, tuple)):
        return [type(val).__name__, [_canonical_value_token(x) for x in val]]
    if isinstance(val, dict):
        pairs = sorted(
            ([_canonical_value_token(k), _canonical_value_token(v)] for k, v in val.items()),
            key=lambda p: json.dumps(p, sort_keys=True),
        )
        return ["dict", pairs]
    return [type(val).__qualname__, repr(val)]


def canonical_outcome_key(outcome: dict[str, Any]) -> str:
    """Build a canonical key capturing return type/value, exception, stdio, warnings, and state deltas."""
    ok = bool(outcome.get("ok"))
    stdout = str(outcome.get("stdout") or "")
    stderr = str(outcome.get("stderr") or "")
    warnings = list(outcome.get("warnings") or ())
    mutated_args = outcome.get("mutated_args") or {}
    self_diff = outcome.get("self_state_diff") or {}
    glob_diff = outcome.get("global_state_diff") or {}
    state_inc = bool(outcome.get("state_incomplete"))
    state_inc_keys = list(outcome.get("state_incomplete_keys") or ())
    if not ok:
        exc_type = str(outcome.get("exc_type") or "")
        exc_msg = str(outcome.get("exc_msg") or "")
        if not exc_type and outcome.get("exc"):
            raw = str(outcome["exc"])
            exc_type, _, exc_msg = raw.partition(":")
            exc_msg = exc_msg.lstrip()
        payload = {
            "ok": False, "exc_type": exc_type, "exc_msg": exc_msg,
            "stdout": stdout, "stderr": stderr, "warnings": warnings,
            "mutated_args": mutated_args, "self_state_diff": self_diff,
            "global_state_diff": glob_diff, "state_incomplete": state_inc,
            "state_incomplete_keys": state_inc_keys,
        }
        return json.dumps(payload, sort_keys=True)
    if outcome.get("serializable") is False:
        val_tok: Any = ["unserializable", str(outcome.get("value_type") or "object"), str(outcome.get("reason") or "")]
    elif "data" in outcome:
        val_tok = outcome["data"]
    elif "val_token" in outcome:
        val_tok = outcome["val_token"]
    elif "val" in outcome:
        val_tok = _canonical_value_token(outcome["val"])
    else:
        val_tok = [str(outcome.get("type") or ""), str(outcome.get("repr") or "")]
    payload = {
        "ok": True, "val": val_tok, "stdout": stdout, "stderr": stderr,
        "warnings": warnings, "mutated_args": mutated_args,
        "self_state_diff": self_diff, "global_state_diff": glob_diff,
        "state_incomplete": state_inc, "state_incomplete_keys": state_inc_keys,
    }
    return json.dumps(payload, sort_keys=True)


def classify_repeated_runs(
    old_runs: list[dict[str, Any]],
    new_runs: list[dict[str, Any]],
) -> RepeatedRunObservation:
    """Classify within-version stability and between-version divergence from repeated runs."""
    n = min(len(old_runs), len(new_runs))
    if n <= 0:
        return RepeatedRunObservation(
            stability=StabilityClassification.INCONCLUSIVE,
            repeat_runs=0,
            old_consistent=False,
            new_consistent=False,
            diverged_between_versions=False,
            old_distinct_count=0,
            new_distinct_count=0,
            detail="No repeated runs executed.",
        )
    old_keys = [canonical_outcome_key(r) for r in old_runs[:n]]
    new_keys = [canonical_outcome_key(r) for r in new_runs[:n]]
    old_distinct = len(set(old_keys))
    new_distinct = len(set(new_keys))
    old_ok = old_distinct == 1
    new_ok = new_distinct == 1

    if not old_ok and not new_ok:
        return RepeatedRunObservation(
            StabilityClassification.BOTH_UNSTABLE, n, False, False, False, old_distinct, new_distinct,
            f"Both old ({old_distinct} outcomes) and new ({new_distinct} outcomes) varied across {n} runs; cannot attribute difference to code change.",
        )
    if not old_ok:
        return RepeatedRunObservation(
            StabilityClassification.UNSTABLE_OLD, n, False, True, False, old_distinct, new_distinct,
            f"Old version varied ({old_distinct} distinct outcomes across {n} runs); classification remains UNKNOWN.",
        )
    if not new_ok:
        return RepeatedRunObservation(
            StabilityClassification.UNSTABLE_NEW, n, True, False, False, old_distinct, new_distinct,
            f"New version varied ({new_distinct} distinct outcomes across {n} runs); classification remains UNKNOWN.",
        )
    if old_keys[0] != new_keys[0]:
        return RepeatedRunObservation(
            StabilityClassification.STABLE_DIFFERENT, n, True, True, True, 1, 1,
            f"Consistent divergence observed across {n} repeated runs on both versions (bounded experimental evidence).",
        )
    return RepeatedRunObservation(
        StabilityClassification.STABLE_EQUAL, n, True, True, False, 1, 1,
        f"Consistent matching outcomes across {n} repeated runs (bounded experimental evidence; does not prove determinism).",
    )
