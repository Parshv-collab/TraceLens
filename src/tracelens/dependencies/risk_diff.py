"""Dependency usage cross-referencing, revision diffing, and risk finding builders."""

from __future__ import annotations

from tracelens.contracts import DependencyRiskFinding, DependencySpec
from tracelens.dependencies.ast_inspector import resolve_import_candidates
from tracelens.dependencies.models import (
    DeprecatedApiHit,
    ImportOccurrence,
    ParsedSpecEntry,
    normalize_package_name,
)
from tracelens.dependencies.pep508 import analyze_spec
from tracelens.security import RedactionPolicy


def _classify_spec_change(
    pkg: str,
    old_e: ParsedSpecEntry,
    new_e: ParsedSpecEntry,
    imp_files: tuple[str, ...],
    imp_syms: tuple[str, ...],
) -> DependencyRiskFinding | None:
    old_p, new_p = analyze_spec(old_e.spec), analyze_spec(new_e.spec)
    if not old_p.is_unpinned and new_p.is_unpinned:
        return DependencyRiskFinding(
            package=pkg, risk_kind="unpinned", severity="high" if imp_files else "medium",
            summary=f"Dependency '{new_e.name}' became unpinned ('{old_e.spec}' -> '{new_e.spec or '*'}').",
            old_spec=old_e.spec, new_spec=new_e.spec or "*", impacted_files=imp_files, impacted_symbols=imp_syms,
        )
    if old_p.primary and new_p.primary:
        if new_p.primary[0] > old_p.primary[0]:
            return DependencyRiskFinding(
                package=pkg, risk_kind="major_bump", severity="high" if imp_files else "medium",
                summary=f"Major version bump for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
                old_spec=old_e.spec, new_spec=new_e.spec, impacted_files=imp_files, impacted_symbols=imp_syms,
            )
        if new_p.primary[0] == old_p.primary[0] and new_p.primary[1] > old_p.primary[1]:
            return DependencyRiskFinding(
                package=pkg, risk_kind="minor_bump", severity="medium" if imp_files else "low",
                summary=f"Minor version bump for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
                old_spec=old_e.spec, new_spec=new_e.spec, impacted_files=imp_files, impacted_symbols=imp_syms,
            )
    widened = (
        (old_p.has_upper_bound and not new_p.has_upper_bound)
        or (old_p.upper is not None and new_p.upper is not None and new_p.upper > old_p.upper)
        or (old_p.lower is not None and new_p.lower is not None and new_p.lower < old_p.lower)
    )
    if widened:
        return DependencyRiskFinding(
            package=pkg, risk_kind="spec_widened", severity="medium",
            summary=f"Version constraint widened for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
            old_spec=old_e.spec, new_spec=new_e.spec, impacted_files=imp_files, impacted_symbols=imp_syms,
        )
    return None


def _diff_single_package(
    pkg: str, b_list: list[ParsedSpecEntry], h_list: list[ParsedSpecEntry],
    imp_files: tuple[str, ...], imp_syms: tuple[str, ...], base_rev: str, head_label: str,
) -> list[DependencyRiskFinding]:
    if not b_list and h_list:
        new_e = h_list[0]
        return [DependencyRiskFinding(
            package=pkg, risk_kind="added_dep", severity="low",
            summary=f"Dependency '{new_e.name}' ({new_e.spec or 'unpinned'}) added in {head_label} relative to {base_rev}.",
            old_spec=None, new_spec=new_e.spec or "*", impacted_files=imp_files, impacted_symbols=imp_syms,
        )]
    if b_list and not h_list:
        old_e = b_list[0]
        if not imp_files:
            return []
        return [DependencyRiskFinding(
            package=pkg, risk_kind="removed_dep_still_imported", severity="high",
            summary=f"Dependency '{old_e.name}' ({old_e.spec or 'unpinned'}) was removed in {head_label} but is still imported in {len(imp_files)} file(s).",
            old_spec=old_e.spec or "*", new_spec=None, impacted_files=imp_files, impacted_symbols=imp_syms,
        )]
    b_src_map = {e.source: e for e in b_list}
    pairs = [(b_src_map[h_e.source], h_e) for h_e in h_list if h_e.source in b_src_map] or [(b_list[0], h_list[0])]
    out: list[DependencyRiskFinding] = []
    seen: set[tuple[str, str]] = set()
    for old_e, new_e in pairs:
        if old_e.spec == new_e.spec or (old_e.spec, new_e.spec) in seen:
            continue
        seen.add((old_e.spec, new_e.spec))
        if finding := _classify_spec_change(pkg, old_e, new_e, imp_files, imp_syms):
            out.append(finding)
    return out


def diff_dependency_specs(
    base_entries: list[ParsedSpecEntry], head_entries: list[ParsedSpecEntry],
    pkg_usage: dict[str, tuple[tuple[str, ...], tuple[str, ...]]], base_rev: str, head_label: str,
) -> list[DependencyRiskFinding]:
    """Diff base vs head dependency specs to detect bumps, widening, additions, and removals."""
    base_by_pkg: dict[str, list[ParsedSpecEntry]] = {}
    head_by_pkg: dict[str, list[ParsedSpecEntry]] = {}
    for e in base_entries:
        base_by_pkg.setdefault(e.norm_name, []).append(e)
    for e in head_entries:
        head_by_pkg.setdefault(e.norm_name, []).append(e)
    findings: list[DependencyRiskFinding] = []
    for pkg in sorted(set(base_by_pkg) | set(head_by_pkg)):
        imp_files, imp_syms = pkg_usage.get(pkg, ((), ()))
        findings.extend(_diff_single_package(pkg, base_by_pkg.get(pkg, []), head_by_pkg.get(pkg, []), imp_files, imp_syms, base_rev, head_label))
    return findings


def build_dependency_specs(
    head_entries: list[ParsedSpecEntry],
    installed_versions: dict[str, str],
) -> tuple[list[DependencySpec], dict[str, list[ParsedSpecEntry]]]:
    """Deduplicate head manifest entries into DependencySpec objects and group by norm name."""
    declared_by_norm: dict[str, list[ParsedSpecEntry]] = {}
    dep_specs: list[DependencySpec] = []
    seen: set[tuple[str, str, str]] = set()
    for e in head_entries:
        declared_by_norm.setdefault(e.norm_name, []).append(e)
        key = (e.norm_name, e.spec, e.source)
        if key not in seen:
            seen.add(key)
            dep_specs.append(DependencySpec(name=e.name, spec=e.spec, source=e.source, installed_version=installed_versions.get(e.norm_name)))
    return dep_specs, declared_by_norm


def cross_reference_usage(
    occurrences: list[ImportOccurrence],
    import_to_dists: dict[str, set[str]],
    self_names: set[str],
    declared_by_norm: dict[str, list[ParsedSpecEntry]],
) -> tuple[dict[str, tuple[tuple[str, ...], tuple[str, ...]]], dict[str, tuple[set[str], set[str]]]]:
    """Cross-reference AST/graph external imports against declared package names."""
    pkg_files: dict[str, set[str]] = {}
    pkg_symbols: dict[str, set[str]] = {}
    missing_imports: dict[str, tuple[set[str], set[str]]] = {}
    for occ in occurrences:
        cands = resolve_import_candidates(occ.top_module, import_to_dists)
        if self_names & cands:
            continue
        matched = sorted(cands & set(declared_by_norm))
        if matched:
            for norm_pkg in matched:
                pkg_files.setdefault(norm_pkg, set()).add(occ.file)
                pkg_symbols.setdefault(norm_pkg, set()).add(occ.symbol)
        else:
            known_dists = sorted(import_to_dists.get(occ.top_module.lower(), set()) or import_to_dists.get(normalize_package_name(occ.top_module), set()))
            miss_key = known_dists[0] if len(known_dists) == 1 else occ.top_module
            fset, sset = missing_imports.setdefault(miss_key, (set(), set()))
            fset.add(occ.file)
            sset.add(occ.symbol)
            for c in cands:
                pkg_files.setdefault(c, set()).add(occ.file)
                pkg_symbols.setdefault(c, set()).add(occ.symbol)
    pkg_usage = {k: (tuple(sorted(pkg_files[k])), tuple(sorted(pkg_symbols.get(k, set())))) for k in pkg_files}
    return pkg_usage, missing_imports


def build_unused_missing_and_deprecated(
    declared_by_norm: dict[str, list[ParsedSpecEntry]],
    pkg_usage: dict[str, tuple[tuple[str, ...], tuple[str, ...]]],
    missing_imports: dict[str, tuple[set[str], set[str]]],
    deprecated_hits: list[DeprecatedApiHit],
    policy: RedactionPolicy,
) -> tuple[list[str], list[DependencyRiskFinding]]:
    """Build unused_dep, missing_dep, and grouped deprecated_api findings."""
    unused_or_missing: list[str] = []
    findings: list[DependencyRiskFinding] = []
    for norm_pkg in sorted(declared_by_norm):
        entries = declared_by_norm[norm_pkg]
        if norm_pkg not in pkg_usage and all(not e.optional_or_dev for e in entries):
            unused_or_missing.append(f"unused:{norm_pkg}")
            findings.append(DependencyRiskFinding(
                package=norm_pkg, risk_kind="unused_dep", severity="low",
                summary=f"Declared dependency '{entries[0].name}' ({entries[0].source}) is not imported in analyzed Python files.",
                old_spec=entries[0].spec or None, new_spec=entries[0].spec or None, impacted_files=(), impacted_symbols=(),
            ))
    for miss_pkg in sorted(missing_imports):
        fset, sset = missing_imports[miss_pkg]
        unused_or_missing.append(f"missing:{miss_pkg}")
        findings.append(DependencyRiskFinding(
            package=miss_pkg, risk_kind="missing_dep", severity="medium",
            summary=f"Imported third-party package '{miss_pkg}' is not declared in project manifests.",
            old_spec=None, new_spec=None, impacted_files=tuple(sorted(fset)), impacted_symbols=tuple(sorted(sset)),
        ))
    dep_grouped: dict[tuple[str, str, str], list[DeprecatedApiHit]] = {}
    for hit in deprecated_hits:
        dep_grouped.setdefault((hit.package, hit.api, hit.severity), []).append(hit)
    for (pkg, api, sev), hits in sorted(dep_grouped.items()):
        imp_f, imp_s = tuple(sorted({h.file for h in hits})), tuple(sorted({h.symbol for h in hits}))
        raw_msg = hits[0].summary if len(hits) == 1 else f"Deprecated API '{api}' used {len(hits)} times across {len(imp_f)} file(s)."
        findings.append(DependencyRiskFinding(
            package=pkg, risk_kind="deprecated_api", severity=sev, summary=policy.redact_text(raw_msg),
            old_spec=None, new_spec=None, impacted_files=imp_f, impacted_symbols=imp_s,
        ))
    return unused_or_missing, findings
