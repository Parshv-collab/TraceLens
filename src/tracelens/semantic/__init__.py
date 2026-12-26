"""Precision Semantic Engine (Area B)."""

from tracelens.semantic.cfg import (
    CfgComparisonPlan,
    CfgPathOutcome,
    compare_functions_cfg,
    lift_function_cfg,
)
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.function_lift import compare_functions, lift_function
from tracelens.semantic.replay import (
    SAFE_REPLAY_BUILTINS,
    replay_function_in_subprocess,
    replay_in_subprocess,
)

__all__ = [
    "CfgComparisonPlan",
    "CfgPathOutcome",
    "SAFE_REPLAY_BUILTINS",
    "compare_expressions",
    "compare_functions",
    "compare_functions_cfg",
    "lift_function",
    "lift_function_cfg",
    "replay_function_in_subprocess",
    "replay_in_subprocess",
]
