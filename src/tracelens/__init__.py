"""TraceLens: Program Behaviour Intelligence platform."""

from tracelens.contracts import (
    INVESTIGATION_SCHEMA_VERSION,
    PLATFORM_VERSION,
    SCHEMA_VERSION,
)
from tracelens.investigate import run_investigation

__all__ = [
    "INVESTIGATION_SCHEMA_VERSION",
    "PLATFORM_VERSION",
    "SCHEMA_VERSION",
    "run_investigation",
]
