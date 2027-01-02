"""Security, integrity hashing, provenance manifests, redaction, and resource limits."""

from __future__ import annotations

import datetime
import functools
import hashlib
import json
import os
import platform as _platform
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from tracelens.contracts import PLATFORM_VERSION, SCHEMA_VERSION, ProvenanceManifest

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


@functools.lru_cache(maxsize=64)
def _compiled_word_parts(words: tuple[str, ...]) -> tuple[tuple[str, ...], ...]:
    parts: list[tuple[str, ...]] = []
    for word in words:
        wp = tuple(tok for tok in _NON_ALNUM_RE.split(word.lower()) if tok)
        if wp:
            parts.append(wp)
    return tuple(parts)


@functools.lru_cache(maxsize=8192)
def _is_sensitive_name_cached(name: str, secret_words: tuple[str, ...]) -> bool:
    camel_split = _CAMEL_SPLIT_RE.sub(r"\1_\2", name).lower()
    tokens = [tok for tok in _NON_ALNUM_RE.split(camel_split) if tok]
    token_set = set(tokens)
    for wp in _compiled_word_parts(secret_words):
        if wp == ("auth",):
            if "auth" in token_set or "oauth" in token_set:
                return True
            continue
        width = len(wp)
        if any(tuple(tokens[i : i + width]) == wp for i in range(len(tokens) - width + 1)):
            return True
    return False


DEFAULT_SECRET_NAME_WORDS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "auth",
    "credential",
    "passphrase",
    "bearer",
)

DEFAULT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PYTHONPATH",
        "PYTHONPYCACHEPREFIX",
        "PYTHONIOENCODING",
        "VIRTUAL_ENV",
        "SYSTEMROOT",  # Needed on Windows for subprocess Python startup.
        "WINDIR",
    }
)

DEFAULT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"),
    re.compile(
        r"(?i)(?:['\"][A-Za-z0-9_.-]*(?:password|passwd|secret|token|api_key|apikey|private_key|credential|auth|passphrase|bearer)[A-Za-z0-9_.-]*['\"]|(?<![A-Za-z0-9_.:])(?:[A-Za-z0-9_]*_)?(?:password|passwd|secret|token|api_key|apikey|private_key|credential|auth|passphrase|bearer)\b)\s*[:=]\s*(?:'[^']{4,}'|\"[^\"]{4,}\"|[^\s'\",}\]]{4,})"
    ),
)

_DEFAULT_COMBINED_SECRET_RE = re.compile(
    "|".join(
        f"(?i:{p.pattern[4:]})" if p.pattern.startswith("(?i)") else f"(?:{p.pattern})"
        for p in DEFAULT_SECRET_PATTERNS
    )
)


def sha256_bytes(data: bytes) -> str:
    """Return hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return hex SHA-256 digest of UTF-8 text."""
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def sha256_json(obj: Any) -> str:
    """Return deterministic SHA-256 digest of a JSON-serializable object."""
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return sha256_text(canonical)


def safe_resolve_under(root: str, target_path: str) -> str:
    """Resolve target_path and verify it stays strictly inside root."""
    if not isinstance(root, str) or not isinstance(target_path, str):
        raise ValueError("Paths must be strings")
    if "\x00" in root or "\x00" in target_path:
        raise ValueError("Path contains NUL byte")
    root_real = os.path.realpath(root)
    candidate = os.path.realpath(
        target_path if os.path.isabs(target_path) else os.path.join(root_real, target_path)
    )
    if os.path.commonpath([root_real, candidate]) != root_real:
        raise ValueError(f"Path escapes project root: {target_path}")
    return candidate


def validate_git_ref(ref: str) -> str:
    """Validate a single git revision/ref name, rejecting flags, ranges, and control chars."""
    if not isinstance(ref, str) or not ref:
        raise ValueError(f"Invalid git ref: {ref!r}")
    if ref.startswith("-") or "\x00" in ref:
        raise ValueError(f"Invalid git ref: {ref!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        raise ValueError(f"Invalid git ref: {ref!r}")
    if ".." in ref or "@{" in ref or "//" in ref:
        raise ValueError(f"Invalid git ref: {ref!r}")
    if ref == "@" or ref.startswith("/") or ref.endswith("/") or ref.endswith(".") or ref.endswith(".lock"):
        raise ValueError(f"Invalid git ref: {ref!r}")
    if any(ch in ref for ch in ("\\", ":", "?", "*", "[")):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return ref


def validate_rel_path(rel_path: str) -> str:
    """Validate a repository-relative path, rejecting traversal, absolutes, and control chars."""
    if not isinstance(rel_path, str) or not rel_path:
        raise ValueError(f"Invalid relative path: {rel_path!r}")
    if "\x00" in rel_path:
        raise ValueError(f"Invalid relative path: {rel_path!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel_path):
        raise ValueError(f"Invalid relative path: {rel_path!r}")
    if (
        os.path.isabs(rel_path)
        or rel_path.startswith(("/", "\\"))
        or (len(rel_path) >= 2 and rel_path[1] == ":")
    ):
        raise ValueError(f"Invalid relative path: {rel_path!r}")
    segments = re.split(r"[/\\]", rel_path)
    if ".." in segments:
        raise ValueError(f"Invalid relative path: {rel_path!r}")
    return rel_path


def get_git_revision(repo_root: str) -> str | None:
    """Return HEAD commit SHA for repo_root, or None if not a git repository."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo_root, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            rev = proc.stdout.strip()
            return rev or None
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def build_provenance(
    repo_root: str,
    config_obj: Any = None,
    input_obj: Any = None,
) -> ProvenanceManifest:
    """Build an immutable provenance manifest for an analysis run or report."""
    root_real = os.path.realpath(repo_root) if os.path.exists(repo_root) else str(repo_root)
    return ProvenanceManifest(
        schema_version=SCHEMA_VERSION,
        platform_version=PLATFORM_VERSION,
        timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        python_version=sys.version.split()[0],
        platform=_platform.platform(),
        repo_root=root_real,
        git_revision=get_git_revision(root_real) if os.path.isdir(root_real) else None,
        config_sha256=sha256_json(config_obj or {}),
        input_sha256=sha256_json(input_obj or {}),
    )


@dataclass(frozen=True)
class RedactionPolicy:
    """Configurable policy for redacting secrets from traces, logs, and reports."""

    secret_name_words: tuple[str, ...] = DEFAULT_SECRET_NAME_WORDS
    secret_patterns: tuple[re.Pattern[str], ...] = DEFAULT_SECRET_PATTERNS
    env_allowlist: frozenset[str] = DEFAULT_ENV_ALLOWLIST
    max_value_length: int = 80
    redacted_marker: str = "[REDACTED]"

    def is_sensitive_name(self, name: str) -> bool:
        return _is_sensitive_name_cached(name, self.secret_name_words)

    def redact_text(self, text: str) -> str:
        """Scrub known secret patterns from arbitrary text."""
        if not text:
            return text
        if self.secret_patterns == DEFAULT_SECRET_PATTERNS:
            if len(text) < 9 or _DEFAULT_COMBINED_SECRET_RE.search(text) is None:
                return text
        out = text
        for pat in self.secret_patterns:
            out = pat.sub(self.redacted_marker, out)
        return out

    def redact_local(self, name: str, value_repr: str) -> str | None:
        """Return redacted/truncated repr for a local variable, or None if suppressed."""
        if self.is_sensitive_name(name):
            return None
        scrubbed = self.redact_text(value_repr)
        return scrubbed[: self.max_value_length]

    def redact_structure(self, obj: Any, max_depth: int = 8) -> Any:
        """Recursively scrub secrets in nested structures without mutating caller objects."""
        if max_depth < 0:
            return "[MAX_DEPTH]"

        def _walk(val: Any, depth: int, active_ids: set[int]) -> Any:
            if val is None or isinstance(val, (bool, int, float)):
                return val
            if isinstance(val, str):
                return self.redact_text(val)
            if isinstance(val, bytes):
                return self.redact_text(val.decode("utf-8", errors="replace"))

            if isinstance(val, (dict, list, tuple, set, frozenset)):
                obj_id = id(val)
                if obj_id in active_ids:
                    return "[CYCLE]"
                if depth >= max_depth:
                    return "[MAX_DEPTH]"
                next_ids = active_ids | {obj_id}
                if isinstance(val, dict):
                    out: dict[Any, Any] = {}
                    for k, v in val.items():
                        clean_k = self.redact_text(k) if isinstance(k, str) else _walk(k, depth + 1, next_ids)
                        if isinstance(k, str) and self.is_sensitive_name(k):
                            out[clean_k] = self.redacted_marker
                        else:
                            out[clean_k] = _walk(v, depth + 1, next_ids)
                    return out
                if isinstance(val, list):
                    return [_walk(item, depth + 1, next_ids) for item in val]
                if isinstance(val, tuple):
                    return tuple(_walk(item, depth + 1, next_ids) for item in val)
                if isinstance(val, set):
                    return {_walk(item, depth + 1, next_ids) for item in val}
                return frozenset(_walk(item, depth + 1, next_ids) for item in val)

            return self.redact_text(repr(val))

        return _walk(obj, 0, set())

    def sanitize_env(
        self,
        base_env: dict[str, str] | None = None,
        overrides: dict[str, str] | None = None,
        inherit_all: bool = False,
    ) -> dict[str, str]:
        """Build a scrubbed environment dict for child workers.

        By default only allowlisted variables are inherited from base_env so
        host credentials are not exposed to untrusted target code.
        """
        src = os.environ if base_env is None else base_env
        if inherit_all:
            env = dict(src)
        else:
            env = {k: v for k, v in src.items() if k in self.env_allowlist}
        if overrides:
            env.update(overrides)
        return env


@dataclass(frozen=True)
class ResourceLimits:
    """Execution bounds for child workers (NOT an OS security sandbox)."""

    timeout_s: float = 30.0
    max_events: int = 2000
    max_memory_mb: int | None = 512
    max_output_bytes: int = 256 * 1024


@dataclass(frozen=True)
class ExecutionPolicy:
    """Explicit execution policy distinguishing AST-only inspection from opt-in execution.

    Subprocess execution with ResourceLimits provides isolation and resource
    bounds only; it is NOT an OS security sandbox against malicious code.
    `allow_execution=False` forbids target-program execution including Stage 3
    sandboxed caller execution; enabling sandboxed caller propagation requires
    both `allow_execution=True` and explicit `allow_sandboxed_propagation=True`.
    """

    allow_execution: bool = False
    sandbox_claim: str = "isolation_only_not_security_sandbox"
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    allow_runtime_tracing: bool = False
    allow_mutation_execution: bool = False
    allow_replay_builtins: bool = False
    allow_sandboxed_propagation: bool = False
    allow_constructor_hydration: bool = False
    allow_forward_caller_exploration: bool = False

    def __post_init__(self) -> None:
        if self.sandbox_claim != "isolation_only_not_security_sandbox":
            raise ValueError(
                "ExecutionPolicy.sandbox_claim must be 'isolation_only_not_security_sandbox'"
            )


def make_posix_rlimit_preexec(limits: ResourceLimits) -> Callable[[], None] | None:
    """Return a preexec_fn applying RLIMIT_AS/RLIMIT_CPU on POSIX, or None elsewhere."""
    if os.name != "posix":
        return None

    def _apply() -> None:
        try:
            import resource

            if limits.max_memory_mb is not None and limits.max_memory_mb > 0:
                mem_bytes = limits.max_memory_mb * 1024 * 1024
                try:
                    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                    new_hard = mem_bytes if hard == resource.RLIM_INFINITY else min(hard, mem_bytes)
                    resource.setrlimit(resource.RLIMIT_AS, (min(mem_bytes, new_hard), new_hard))
                except (ValueError, OSError):
                    pass
            if limits.timeout_s > 0:
                cpu_s = max(1, int(limits.timeout_s) + 1)
                try:
                    soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
                    new_hard = cpu_s if hard == resource.RLIM_INFINITY else min(hard, cpu_s)
                    resource.setrlimit(resource.RLIMIT_CPU, (min(cpu_s, new_hard), new_hard))
                except (ValueError, OSError):
                    pass
        except ImportError:
            pass

    return _apply
