"""Pluggable Investigation Pipeline package for TraceLens."""

from __future__ import annotations

from tracelens.investigation.pipeline import (
    STAGE_REGISTRY,
    FunctionStage,
    InvestigationContext,
    InvestigationStage,
    register_stage,
    run_pipeline,
)

__all__ = [
    "FunctionStage",
    "InvestigationContext",
    "InvestigationStage",
    "STAGE_REGISTRY",
    "register_stage",
    "run_pipeline",
]
