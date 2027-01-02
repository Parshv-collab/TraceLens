"""Side-effect rules, canonical sink tables, and scoped effect profile contracts (Stage 3.1 P2)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class EffectKind(str, Enum):
    """Classification of static side-effect and dynamic-dispatch boundaries."""

    EXTERNAL_IO = "external_io"
    IMPORT_EFFECT = "import_effect"
    DYNAMIC_CODE = "dynamic_code"
    GLOBAL_MUTATION = "global_mutation"
    UNRESOLVED_DYNAMIC = "unresolved_dynamic"


BLOCKING_EFFECT_KINDS: frozenset[EffectKind] = frozenset(
    {EffectKind.EXTERNAL_IO, EffectKind.IMPORT_EFFECT, EffectKind.DYNAMIC_CODE}
)

DANGEROUS_MODULES: frozenset[str] = frozenset(
    {
        "socket",
        "socketserver",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "subprocess",
        "shutil",
        "ctypes",
        "importlib",
        "sqlite3",
        "pty",
        "tempfile",
        "multiprocessing",
    }
)

DANGEROUS_DOTTED_PREFIXES: tuple[str, ...] = ("urllib.request", "urllib.error", "asyncio.subprocess")

DANGEROUS_OS_ATTRS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "remove",
        "unlink",
        "rmdir",
        "rename",
        "replace",
        "chmod",
        "chown",
        "fork",
        "forkpty",
        "kill",
        "killpg",
        "mkdir",
        "makedirs",
        "symlink",
        "link",
        "open",
        "write",
        "putenv",
        "unsetenv",
        "truncate",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
    }
)

DYNAMIC_CODE_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr"}
)

READONLY_INTROSPECTION_PREFIXES: tuple[str, ...] = ("importlib.metadata.", "importlib.resources.")

DANGEROUS_IO_METHODS: frozenset[str] = frozenset(
    {
        "write_text",
        "write_bytes",
        "unlink",
        "rmdir",
        "mkdir",
        "rmtree",
        "connect",
        "create_connection",
        "sendall",
        "sendto",
        "executemany",
        "execute",
        "write",
        "writelines",
    }
)

DANGEROUS_NETWORK_METHODS: frozenset[str] = frozenset({"urlopen", "urlretrieve", "get", "post", "put", "delete", "patch", "request"})

MUTATING_CONTAINER_METHODS: frozenset[str] = frozenset(
    {"append", "extend", "insert", "pop", "remove", "clear", "sort", "reverse", "update", "setdefault", "add", "discard"}
)

PURE_STDLIB_PREFIXES: tuple[str, ...] = (
    "math.",
    "cmath.",
    "decimal.",
    "fractions.",
    "statistics.",
    "functools.",
    "itertools.",
    "operator.",
    "collections.",
    "typing.",
    "dataclasses.",
    "re.",
    "json.",
    "copy.",
    "enum.",
    "bisect.",
    "heapq.",
    "string.",
    "hashlib.",
    "hmac.",
    "base64.",
    "html.",
    "codecs.",
    "warnings.",
    "urllib.parse.",
    "datetime.",
    "os.path.",
    "struct.",
    "zlib.",
    "binascii.",
    "unicodedata.",
    "types.",
    "abc.",
    "weakref.",
    "http.client.responses.",
    "http.HTTPStatus.",
)

PURE_SPECIAL_CALLS: frozenset[str] = frozenset(
    {"logging.getLogger", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath", "io.StringIO", "io.BytesIO"}
)

SAFE_TOP_CONSTRUCTORS: frozenset[str] = frozenset(
    {
        "dataclass",
        "dataclasses.dataclass",
        "typing.TypeVar",
        "TypeVar",
        "typing.ParamSpec",
        "ParamSpec",
        "collections.namedtuple",
        "namedtuple",
        "re.compile",
        "frozenset",
        "set",
        "dict",
        "list",
        "tuple",
        "logging.getLogger",
    }
)


@dataclass(frozen=True)
class EffectFinding:
    """Single detected side effect, state mutation, or unresolved dynamic boundary."""

    kind: EffectKind
    label: str
    symbol: str
    call_chain: tuple[str, ...] = ()
    lineno: int = 0

    def format_short(self) -> str:
        chain = " -> ".join(self.call_chain) if self.call_chain else self.symbol
        return f"{chain} ({self.label})" if chain else self.label


@dataclass(frozen=True)
class FunctionEffectProfile:
    """Complete function-scoped and transitive effect summary for a target symbol."""

    target_symbol: str
    findings: tuple[EffectFinding, ...] = ()

    @property
    def blocking_sinks(self) -> tuple[EffectFinding, ...]:
        return tuple(f for f in self.findings if f.kind in BLOCKING_EFFECT_KINDS)

    @property
    def state_mutations(self) -> tuple[EffectFinding, ...]:
        return tuple(f for f in self.findings if f.kind == EffectKind.GLOBAL_MUTATION)

    @property
    def unresolved_dynamic(self) -> tuple[EffectFinding, ...]:
        return tuple(f for f in self.findings if f.kind == EffectKind.UNRESOLVED_DYNAMIC)

    @property
    def has_blocking_sinks(self) -> bool:
        return bool(self.blocking_sinks)

    @property
    def has_state_mutation(self) -> bool:
        return bool(self.state_mutations)

    @property
    def has_unresolved_dynamic(self) -> bool:
        return bool(self.unresolved_dynamic)

    def format_chains(self, kinds: set[EffectKind] | None = None, limit: int = 3) -> str:
        picked = [f for f in self.findings if kinds is None or f.kind in kinds]
        labels = list(dict.fromkeys(f.format_short() for f in picked))
        return "; ".join(labels[:limit])


def is_pure_stdlib_call(target: str) -> bool:
    """Return True only when `target` is a known pure stdlib/constructor call."""
    return target in PURE_SPECIAL_CALLS or target.startswith((*PURE_STDLIB_PREFIXES, "builtins."))


def classify_target_call(target: str) -> tuple[EffectKind, str] | None:
    """Classify a resolved dotted callable name (`os.unlink`, `requests.post`, etc.) if non-pure."""
    if not target:
        return None
    if target in PURE_SPECIAL_CALLS or target.startswith(PURE_STDLIB_PREFIXES):
        return None
    top, _, rest = target.partition(".")
    if target in DYNAMIC_CODE_NAMES or (top == "builtins" and rest in DYNAMIC_CODE_NAMES):
        return EffectKind.DYNAMIC_CODE, f"call:{rest or target}"
    if target.startswith(READONLY_INTROSPECTION_PREFIXES):
        return EffectKind.UNRESOLVED_DYNAMIC, f"introspect:{target}"
    if top == "importlib":
        return EffectKind.DYNAMIC_CODE, f"call:{target}"
    if top == "os" and rest in DANGEROUS_OS_ATTRS:
        return EffectKind.EXTERNAL_IO, f"attr:os.{rest}"
    if target.startswith(DANGEROUS_DOTTED_PREFIXES) or top in DANGEROUS_MODULES:
        return EffectKind.EXTERNAL_IO, f"call:{target}"
    if target in ("builtins.open", "open", "io.open"):
        return None  # Handled with mode awareness at AST call site.
    return None
