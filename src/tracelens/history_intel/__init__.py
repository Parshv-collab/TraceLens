"""Historical Intelligence (Area E)."""

from tracelens.history_intel.bisect import BisectStep, SemanticBisectResult, semantic_bisect
from tracelens.history_intel.commits import HistoricalExpressionDiff, analyze_commit_diff
from tracelens.history_intel.evolution import (
    SymbolEvolutionStep,
    SymbolEvolutionTimeline,
    track_symbol_evolution,
)

__all__ = [
    "BisectStep",
    "HistoricalExpressionDiff",
    "SemanticBisectResult",
    "SymbolEvolutionStep",
    "SymbolEvolutionTimeline",
    "analyze_commit_diff",
    "semantic_bisect",
    "track_symbol_evolution",
]
