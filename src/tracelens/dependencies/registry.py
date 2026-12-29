"""Open/Closed manifest extractor registry for dependency ecosystems."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol, runtime_checkable

from tracelens.dependencies.models import ManifestContext


@runtime_checkable
class ManifestExtractor(Protocol):
    """Protocol for a pluggable manifest/ecosystem dependency extractor."""

    name: str
    order: int

    def extract(self, ctx: ManifestContext) -> None:
        """Extract dependency specs into `ctx.entries`, `ctx.self_names`, and `ctx.manifest_files`."""


@dataclass(frozen=True)
class FunctionExtractor:
    """Adapter wrapping a plain callable as a ManifestExtractor."""

    name: str
    order: int
    fn: Callable[[ManifestContext], None]

    def extract(self, ctx: ManifestContext) -> None:
        self.fn(ctx)


EXTRACTOR_REGISTRY: list[ManifestExtractor] = []


def register_extractor(
    name: str,
    order: int,
) -> Callable[[Callable[[ManifestContext], None]], Callable[[ManifestContext], None]]:
    """Register a manifest extractor function into EXTRACTOR_REGISTRY."""

    def _decorator(fn: Callable[[ManifestContext], None]) -> Callable[[ManifestContext], None]:
        EXTRACTOR_REGISTRY[:] = [e for e in EXTRACTOR_REGISTRY if e.name != name]
        EXTRACTOR_REGISTRY.append(FunctionExtractor(name=name, order=order, fn=fn))
        return fn

    return _decorator


def run_extractors(
    ctx: ManifestContext,
    extractors: list[ManifestExtractor] | None = None,
) -> None:
    """Run registered manifest extractors in deterministic order."""
    active = sorted(extractors if extractors is not None else EXTRACTOR_REGISTRY, key=lambda e: e.order)
    for ext in active:
        ext.extract(ctx)
