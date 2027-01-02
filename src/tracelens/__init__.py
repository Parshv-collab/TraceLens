"""TraceLens: Program Behaviour Intelligence platform."""

from tracelens.contracts import (
    INVESTIGATION_SCHEMA_VERSION,
    PLATFORM_VERSION,
    SCHEMA_VERSION,
    DiscoveryBudget,
)
from tracelens.investigate import discover_behavioural_bugs, run_investigation

__all__ = [
    "DiscoveryBudget",
    "INVESTIGATION_SCHEMA_VERSION",
    "PLATFORM_VERSION",
    "SCHEMA_VERSION",
    "discover_behavioural_bugs",
    "run_investigation",
]
