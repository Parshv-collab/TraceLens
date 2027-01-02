"""Content-addressed cache for revision trees, ProjectGraph, ExtendedGraphIntel, and RepoEffectIndex (Phase D5)."""

from __future__ import annotations

import hashlib
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass

from tracelens.semantic.effect_scope import RepoEffectIndex
from tracelens.source.graph import ProjectGraph, build_project_graph
from tracelens.source.graph_extensions import ExtendedGraphIntel, build_extended_graph_intel


def compute_tree_digest(tree: dict[str, str]) -> str:
    """Return a deterministic SHA-256 digest over sorted `(rel_path, content)` pairs."""
    h = hashlib.sha256()
    for rel in sorted(tree):
        norm = rel.replace("\\", "/")
        h.update(norm.encode("utf-8"))
        h.update(b"\x00")
        h.update(tree[rel].encode("utf-8", errors="replace"))
        h.update(b"\n")
    return h.hexdigest()


@dataclass(frozen=True)
class SnapshotBundle:
    """Cached structural and effect indices for a fixed source tree digest."""

    tree_sha256: str
    graph: ProjectGraph
    ext_intel: ExtendedGraphIntel
    eff_index: RepoEffectIndex


class SnapshotArtifactCache:
    """Thread-safe LRU cache keyed by `(repo_real, tree_sha256)` so edits never go stale."""

    def __init__(self, max_entries: int = 16) -> None:
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.RLock()
        self._entries: OrderedDict[tuple[str, str], SnapshotBundle] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, repo_root: str, tree_sha256: str) -> SnapshotBundle | None:
        key = (os.path.realpath(repo_root), tree_sha256)
        with self._lock:
            bun = self._entries.get(key)
            if bun is not None:
                self._entries.move_to_end(key)
                self.hits += 1
            return bun

    def put(self, repo_root: str, bundle: SnapshotBundle) -> SnapshotBundle:
        key = (os.path.realpath(repo_root), bundle.tree_sha256)
        with self._lock:
            self._entries[key] = bundle
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        return bundle

    def get_or_build(
        self,
        repo_root: str,
        tree: dict[str, str],
        *,
        tree_sha256: str | None = None,
        prebuilt_graph: ProjectGraph | None = None,
        prebuilt_ext: ExtendedGraphIntel | None = None,
    ) -> SnapshotBundle:
        """Fetch cached graphs/effects for `tree` or construct and store them deterministically."""
        digest = tree_sha256 or compute_tree_digest(tree)
        existing = self.get(repo_root, digest)
        if existing is not None:
            return existing
        with self._lock:
            existing = self.get(repo_root, digest)
            if existing is not None:
                return existing
            self.misses += 1
            norm_tree = {k.replace("\\", "/"): v for k, v in tree.items()}
            g = prebuilt_graph if prebuilt_graph is not None else build_project_graph(repo_root, files=norm_tree)
            ext = (
                prebuilt_ext
                if prebuilt_ext is not None
                else build_extended_graph_intel(repo_root, g, files=norm_tree)
            )
            eff = RepoEffectIndex(norm_tree)
            return self.put(repo_root, SnapshotBundle(digest, g, ext, eff))

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"hits": self.hits, "misses": self.misses, "entries": len(self._entries)}

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.hits = 0
            self.misses = 0


GLOBAL_DISCOVERY_CACHE = SnapshotArtifactCache(max_entries=16)
