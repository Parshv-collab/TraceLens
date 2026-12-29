"""Open/Closed registries for correlation passes and contradiction rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable


@runtime_checkable
class CorrelationPass(Protocol):
    """Protocol for a pluggable EvidenceGraph construction/correlation pass."""

    name: str
    order: int

    def run(self, ctx: Any) -> None:
        """Populate nodes and/or edges on `ctx`."""


@dataclass(frozen=True)
class FunctionCorrelationPass:
    """Adapter turning a plain callable into a CorrelationPass."""

    name: str
    order: int
    fn: Callable[[Any], None]

    def run(self, ctx: Any) -> None:
        self.fn(ctx)


CORRELATION_PASS_REGISTRY: list[CorrelationPass] = []
CONTRADICTION_RULE_REGISTRY: list[CorrelationPass] = []


def register_correlation_pass(
    name: str,
    order: int,
) -> Callable[[Callable[[Any], None]], Callable[[Any], None]]:
    """Register a correlation pass in CORRELATION_PASS_REGISTRY."""

    def _decorator(fn: Callable[[Any], None]) -> Callable[[Any], None]:
        CORRELATION_PASS_REGISTRY[:] = [p for p in CORRELATION_PASS_REGISTRY if p.name != name]
        CORRELATION_PASS_REGISTRY.append(FunctionCorrelationPass(name=name, order=order, fn=fn))
        return fn

    return _decorator


def register_contradiction_rule(
    name: str,
    order: int,
) -> Callable[[Callable[[Any], None]], Callable[[Any], None]]:
    """Register a contradiction detection rule in CONTRADICTION_RULE_REGISTRY."""

    def _decorator(fn: Callable[[Any], None]) -> Callable[[Any], None]:
        CONTRADICTION_RULE_REGISTRY[:] = [r for r in CONTRADICTION_RULE_REGISTRY if r.name != name]
        CONTRADICTION_RULE_REGISTRY.append(FunctionCorrelationPass(name=name, order=order, fn=fn))
        return fn

    return _decorator


def run_correlation_passes(ctx: Any, passes: list[CorrelationPass] | None = None) -> None:
    """Execute registered correlation passes in ascending order."""
    for p in sorted(passes if passes is not None else CORRELATION_PASS_REGISTRY, key=lambda x: x.order):
        p.run(ctx)


def run_contradiction_rules(ctx: Any, rules: list[CorrelationPass] | None = None) -> None:
    """Execute registered contradiction detection rules in ascending order."""
    for r in sorted(rules if rules is not None else CONTRADICTION_RULE_REGISTRY, key=lambda x: x.order):
        r.run(ctx)
