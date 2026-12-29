"""PEP 508 requirement parsing and version-spec analysis helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from tracelens.dependencies.models import ParsedSpecEntry, normalize_package_name

_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?|[A-Za-z0-9])\s*(?:\[([^\]]*)\])?\s*(.*)$"
)
_SPEC_CLAUSE_RE = re.compile(
    r"(===|==|~=|>=|<=|!=|>|<|\^|~)\s*([0-9]+(?:\.[0-9]+)*(?:[A-Za-z0-9.*_-]*)?)"
)


def strip_req_comment(line: str) -> str:
    """Strip full-line or inline # comments while preserving URL #egg= fragments."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    if "://" in stripped or " @ " in stripped:
        return re.sub(r"\s+#.*$", "", stripped).strip()
    return re.sub(r"(?:^|\s+)#.*$", "", stripped).strip()


def join_req_continuations(content: str) -> list[str]:
    """Join backslash-continued lines in requirements.txt content."""
    logical_lines: list[str] = []
    buf: list[str] = []
    for raw in content.splitlines():
        line = raw.rstrip("\r\n")
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf.append(line[:-1].rstrip())
            continue
        if buf:
            buf.append(line.lstrip())
            logical_lines.append(" ".join(part for part in buf if part))
            buf.clear()
        else:
            logical_lines.append(line)
    if buf:
        logical_lines.append(" ".join(part for part in buf if part))
    return logical_lines


def clean_spec_str(raw_spec: str) -> str:
    """Normalize a raw PEP 508 version specifier or direct URL string."""
    s = raw_spec.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    if not s:
        return ""
    if s.startswith("@"):
        return re.sub(r"\s+", " ", s)
    parts = [re.sub(r"\s+", "", p.strip()) for p in s.split(",") if p.strip()]
    return ",".join(parts)


def parse_pep508_requirement(
    raw: str,
    source: str,
    *,
    optional_or_dev: bool = False,
) -> ParsedSpecEntry | None:
    """Parse a single PEP 508 requirement line (without network calls)."""
    cleaned = strip_req_comment(raw)
    no_marker = cleaned.split(";", 1)[0].strip() if cleaned else ""
    if not no_marker:
        return None
    if "://" in no_marker and "#egg=" in no_marker and not _PEP508_RE.match(no_marker.split("://", 1)[0]):
        egg_part = no_marker.split("#egg=", 1)[1].split("&", 1)[0].strip()
        if not egg_part:
            return None
        name_only = egg_part.split("[", 1)[0].strip()
        return ParsedSpecEntry(name_only, normalize_package_name(name_only), no_marker, source, optional_or_dev)
    match = _PEP508_RE.match(no_marker)
    if not match:
        return None
    name = match.group(1).strip()
    rest = clean_spec_str(match.group(3) or "")
    return ParsedSpecEntry(name, normalize_package_name(name), rest, source, optional_or_dev)


@dataclass(frozen=True)
class ParsedVersionSpec:
    """Parsed lower/upper bounds of a version constraint string."""

    is_unpinned: bool
    has_upper_bound: bool
    lower: tuple[int, int, int] | None
    upper: tuple[int, int, int] | None
    primary: tuple[int, int, int] | None


def ver_tuple(ver_str: str) -> tuple[int, int, int] | None:
    """Parse up to 3 numeric version segments into a comparable tuple."""
    nums: list[int] = []
    for part in ver_str.split("."):
        m = re.match(r"^(\d+)", part)
        if not m:
            break
        nums.append(int(m.group(1)))
        if len(nums) == 3:
            break
    if not nums:
        return None
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _apply_spec_clause(
    op: str,
    ver_raw: str,
    vt: tuple[int, int, int],
    lower: tuple[int, int, int] | None,
    upper: tuple[int, int, int] | None,
    has_upper: bool,
) -> tuple[tuple[int, int, int] | None, tuple[int, int, int] | None, bool]:
    if op in ("==", "==="):
        if "*" in ver_raw:
            seg_count = len([p for p in ver_raw.split(".") if p != "*"])
            cand_u = (vt[0] + 1, 0, 0) if seg_count <= 1 else (vt[0], vt[1] + 1, 0)
            return (vt if lower is None else max(lower, vt)), cand_u, True
        return (vt if lower is None else max(lower, vt)), (vt if upper is None else min(upper, vt)), True
    if op in (">=", ">"):
        return (vt if lower is None else max(lower, vt)), upper, has_upper
    if op in ("<=", "<"):
        return lower, (vt if upper is None else min(upper, vt)), True
    if op == "~=":
        cand_u = (vt[0] + 1, 0, 0) if len(ver_raw.split(".")) <= 2 else (vt[0], vt[1] + 1, 0)
        return (vt if lower is None else max(lower, vt)), (cand_u if upper is None else min(upper, cand_u)), True
    if op == "^":
        cand_u = (vt[0] + 1, 0, 0) if vt[0] > 0 else ((0, vt[1] + 1, 0) if vt[1] > 0 else (0, 0, vt[2] + 1))
        return (vt if lower is None else max(lower, vt)), (cand_u if upper is None else min(upper, cand_u)), True
    if op == "~":
        cand_u = (vt[0] + 1, 0, 0) if len(ver_raw.split(".")) <= 1 else (vt[0], vt[1] + 1, 0)
        return (vt if lower is None else max(lower, vt)), (cand_u if upper is None else min(upper, cand_u)), True
    return lower, upper, has_upper


def analyze_spec(spec: str) -> ParsedVersionSpec:
    """Analyze a version constraint string into lower/upper bounds."""
    s = spec.strip()
    if not s or s == "*":
        return ParsedVersionSpec(True, False, None, None, None)
    clauses = _SPEC_CLAUSE_RE.findall(s)
    if not clauses:
        return ParsedVersionSpec(False, False, None, None, None)
    lower: tuple[int, int, int] | None = None
    upper: tuple[int, int, int] | None = None
    primary: tuple[int, int, int] | None = None
    has_upper = False
    for op, ver_raw in clauses:
        vt = ver_tuple(ver_raw)
        if vt is None:
            continue
        if primary is None:
            primary = vt
        lower, upper, has_upper = _apply_spec_clause(op, ver_raw, vt, lower, upper, has_upper)
    return ParsedVersionSpec(False, has_upper, lower, upper, primary)
