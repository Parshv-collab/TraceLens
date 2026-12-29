"""Shared constants and data models for offline dependency intelligence (C4)."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from typing import Callable

COMMON_IMPORT_TO_DISTS: dict[str, tuple[str, ...]] = {
    "aiohttp": ("aiohttp",),
    "attr": ("attrs",),
    "attrs": ("attrs",),
    "bs4": ("beautifulsoup4",),
    "celery": ("celery",),
    "click": ("click",),
    "crypto": ("pycryptodome", "pycryptodomex"),
    "cryptodome": ("pycryptodomex",),
    "cv2": ("opencv-python", "opencv-python-headless", "opencv-contrib-python"),
    "dateutil": ("python-dateutil",),
    "decouple": ("python-decouple",),
    "django": ("django",),
    "docx": ("python-docx",),
    "dotenv": ("python-dotenv",),
    "fastapi": ("fastapi",),
    "fitz": ("pymupdf",),
    "flask": ("flask",),
    "fpdf": ("fpdf2",),
    "gi": ("pygobject",),
    "git": ("gitpython",),
    "google": ("google-api-python-client", "google-auth", "google-cloud-storage", "protobuf"),
    "httpx": ("httpx",),
    "hypothesis": ("hypothesis",),
    "itsdangerous": ("itsdangerous",),
    "jinja2": ("jinja2",),
    "jose": ("python-jose",),
    "jwt": ("pyjwt",),
    "lxml": ("lxml",),
    "magic": ("python-magic",),
    "markupsafe": ("markupsafe",),
    "multipart": ("python-multipart",),
    "nacl": ("pynacl",),
    "numpy": ("numpy",),
    "openpyxl": ("openpyxl",),
    "openssl": ("pyopenssl",),
    "packaging": ("packaging",),
    "pandas": ("pandas",),
    "pil": ("pillow",),
    "pkg_resources": ("setuptools",),
    "pptx": ("python-pptx",),
    "pydantic": ("pydantic",),
    "pydantic_settings": ("pydantic-settings",),
    "pytest": ("pytest",),
    "redis": ("redis",),
    "requests": ("requests",),
    "rich": ("rich",),
    "ruamel": ("ruamel-yaml",),
    "scipy": ("scipy",),
    "serial": ("pyserial",),
    "setuptools": ("setuptools",),
    "sklearn": ("scikit-learn",),
    "socks": ("pysocks",),
    "sqlalchemy": ("sqlalchemy",),
    "starlette": ("starlette",),
    "tomli": ("tomli",),
    "torch": ("torch",),
    "typer": ("typer",),
    "typing_extensions": ("typing-extensions",),
    "urllib3": ("urllib3",),
    "usb": ("pyusb",),
    "werkzeug": ("werkzeug",),
    "wx": ("wxpython",),
    "xlrd": ("xlrd",),
    "yaml": ("pyyaml",),
    "z3": ("z3-solver",),
}

COLLECTIONS_DEPRECATED_ABCS: frozenset[str] = frozenset(
    {
        "AsyncGenerator", "AsyncIterable", "AsyncIterator", "Awaitable", "Buffer", "ByteString",
        "Callable", "Collection", "Container", "Coroutine", "Generator", "Hashable",
        "ItemsView", "Iterable", "Iterator", "KeysView", "Mapping", "MappingView",
        "MutableMapping", "MutableSequence", "MutableSet", "Reversible", "Sequence",
        "Set", "Sized", "ValuesView",
    }
)

STDLIB_MODULES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", frozenset())) | {"__future__", "builtins"}
REQ_FILE_PATTERN = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)


def normalize_package_name(name: str) -> str:
    """Apply PEP 503 package name normalization."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


@dataclass(frozen=True)
class ParsedSpecEntry:
    """Single parsed dependency requirement from a manifest."""

    name: str
    norm_name: str
    spec: str
    source: str
    optional_or_dev: bool = False


@dataclass(frozen=True)
class ImportOccurrence:
    """Single external import occurrence in project Python code."""

    top_module: str
    full_module: str
    file: str
    lineno: int
    symbol: str


@dataclass(frozen=True)
class DeprecatedApiHit:
    """Single deprecated/removed stdlib or third-party API usage hit."""

    package: str
    api: str
    severity: str
    summary: str
    file: str
    lineno: int
    symbol: str


@dataclass
class ManifestContext:
    """Input/output context passed to registered ManifestExtractor plugins."""

    root_files: set[str]
    extra_candidates: set[str]
    read_file: Callable[[str], str | None]
    read_include: Callable[[str, str], tuple[str, str, str] | None]
    resolve_req_key: Callable[[str], str | None]
    limitations: list[str]
    entries: list[ParsedSpecEntry]
    self_names: set[str]
    manifest_files: set[str]
