"""Independently verified external OSS ground-truth dataset for Stage 6B."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase

OSS_CACHE_ROOT = Path(os.environ.get("TRACELENS_STAGE6B_CACHE_ROOT", "/tmp/stage6b_oss"))


def _git_origin_url(repo_dir: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo_dir), "remote", "get-url", "origin"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def ensure_oss_repo(repo_name: str, repo_url: str, cache_root: Path = OSS_CACHE_ROOT) -> Path:
    """Return local clone path for an external OSS repo, cloning if absent.

    Existing caches are accepted only when their origin matches ``repo_url``;
    a wrong or corrupt cache entry fails instead of silently changing the dataset.
    """
    repo_dir = cache_root / repo_name
    if (repo_dir / ".git").is_dir():
        origin = _git_origin_url(repo_dir)
        if origin.rstrip("/") != repo_url.rstrip("/"):
            raise RuntimeError(
                f"Cache repo {repo_dir} has origin {origin!r}, expected {repo_url!r}"
            )
        return repo_dir
    if repo_dir.exists():
        raise RuntimeError(f"Cache path {repo_dir} exists but is not a git repository")
    cache_root.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--quiet", repo_url, str(repo_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    return repo_dir


def _rev_parse(repo_dir: Path, rev: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", rev],
        text=True,
    ).strip()


# 24 external OSS commits across 5 pure-Python repositories:
# - 15 independently verified bug-fix commits (CONFIRMED_REGRESSION: parent fails, fix passes)
# - 9 independently verified non-regression commits (EQUIVALENT: refactor/typing/docs/cleanup)
# Split: 8 development, 8 validation, 8 held_out (5 positive + 3 negative per split).
_RAW_SPECS: tuple[dict[str, Any], ...] = (
    # ---- DEVELOPMENT (8 cases: 5 positive, 3 negative) ----
    {
        "case_id": "OSS-01",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "ea68d21c2a",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "bottle: static_file If-Modified-Since float mtime rounding",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent compares float stats.st_mtime against integer HTTP_IF_MODIFIED_SINCE, returning 200 instead of 304.",
        "target_file": "bottle.py",
        "target_func": "static_file",
        "module_name": "bottle",
        "test_file": "test/test_sendfile.py",
        "is_method": False,
        "reproducer_code": """
import tempfile, os, bottle
with tempfile.NamedTemporaryFile(delete=False) as f:
    f.write(b"hello")
    p = f.name
try:
    os.utime(p, (1700000000.75, 1700000000.75))
    root, name = os.path.dirname(p), os.path.basename(p)
    lm = bottle.static_file(name, root=root).headers["Last-Modified"]
    bottle.request.environ["HTTP_IF_MODIFIED_SINCE"] = lm
    r2 = bottle.static_file(name, root=root)
    assert r2.status_code == 304, f"got {r2.status_code}"
finally:
    bottle.request.environ.pop("HTTP_IF_MODIFIED_SINCE", None)
    os.unlink(p)
""",
    },
    {
        "case_id": "OSS-02",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "e9853923ee",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "bottle: _parse_http_header ValueError on malformed parameter",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises ValueError: not enough values to unpack on 'text/plain;q'.",
        "target_file": "bottle.py",
        "target_func": "_parse_http_header",
        "module_name": "bottle",
        "test_file": "test/test_html_helper.py",
        "is_method": False,
        "reproducer_code": """
import bottle
res = bottle._parse_http_header("text/plain;q")
assert res == [("text/plain", {"q": ""})], f"got {res}"
""",
    },
    {
        "case_id": "OSS-05",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "c53d3732b9",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "click: Option.get_error_hint show_envvar sequence formatting",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent formats envvar=['A','B'] with repr(list) instead of joining quoted names.",
        "target_file": "src/click/core.py",
        "target_func": "get_error_hint",
        "module_name": "click.core",
        "test_file": "tests/test_options.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import click
opt = click.Option(["--foo"], envvar=["A", "B"], show_envvar=True)
hint = opt.get_error_hint(None)
assert hint == "'--foo' (env var: 'A', 'B')", f"got {hint!r}"
""",
    },
    {
        "case_id": "OSS-10",
        "repo_name": "markupsafe",
        "repo_url": "https://github.com/pallets/markupsafe.git",
        "fix_ref": "7add29c77b",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "markupsafe: escape uses type(s) is str instead of s.__class__",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent checks s.__class__ is str, crashing with AttributeError on proxy objects with __html__.",
        "target_file": "src/markupsafe/__init__.py",
        "target_func": "escape",
        "module_name": "markupsafe",
        "test_file": "tests/test_markupsafe.py",
        "is_method": False,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import markupsafe
class StrProxy:
    __class__ = str
    def __html__(self):
        return "<b>ok</b>"
res = str(markupsafe.escape(StrProxy()))
assert res == "<b>ok</b>", f"got {res!r}"
""",
    },
    {
        "case_id": "OSS-11",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "8051a4dd76",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "pluggy: PluginManager.unregister raises TypeError instead of assert",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent uses assert (skipped under -O, AssertionError instead of TypeError).",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "unregister",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import pluggy
pm = pluggy.PluginManager("demo")
try:
    pm.unregister()
    raise AssertionError("expected TypeError")
except TypeError:
    pass
""",
    },
    {
        "case_id": "OSS-15",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "2a743a302a",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "bottle: refactor dict() call to dict comprehension",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Equivalent syntax refactor in bottle.py; identical runtime behaviour.",
        "target_file": "bottle.py",
        "target_func": "parse_auth",
        "module_name": "bottle",
        "test_file": "test/test_auth.py",
        "is_method": False,
        "reproducer_code": "import bottle; app = bottle.Bottle(); assert app.config is not None",
    },
    {
        "case_id": "OSS-19",
        "repo_name": "itsdangerous",
        "repo_url": "https://github.com/pallets/itsdangerous.git",
        "fix_ref": "c294b2fb47",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "itsdangerous: add pyright ignore comments only",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Comment-only typing annotations; zero runtime change.",
        "target_file": "src/itsdangerous/timed.py",
        "target_func": "unsign",
        "module_name": "itsdangerous.timed",
        "test_file": "tests/test_itsdangerous/test_timed.py",
        "is_method": True,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from itsdangerous import TimestampSigner; s = TimestampSigner('k'); tok = s.sign('v'); assert s.unsign(tok) == b'v'",
    },
    {
        "case_id": "OSS-20",
        "repo_name": "markupsafe",
        "repo_url": "https://github.com/pallets/markupsafe.git",
        "fix_ref": "e1b29340f4",
        "split": DatasetSplit.DEVELOPMENT,
        "title": "markupsafe: Markup.striptags simplify with walrus operator",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Equivalent loop refactor in Markup.striptags.",
        "target_file": "src/markupsafe/__init__.py",
        "target_func": "striptags",
        "module_name": "markupsafe",
        "test_file": "tests/test_markupsafe.py",
        "is_method": True,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from markupsafe import Markup; assert Markup('<b>a<!-- c -->b</b>').striptags() == 'ab'",
    },
    # ---- VALIDATION (8 cases: 5 positive, 3 negative) ----
    {
        "case_id": "OSS-03",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "b73bd1db5b",
        "split": DatasetSplit.VALIDATION,
        "title": "bottle: static_file ignores If-Modified-Since when If-None-Match present",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent returns 304 on matching If-Modified-Since even when If-None-Match mismatches.",
        "target_file": "bottle.py",
        "target_func": "static_file",
        "module_name": "bottle",
        "test_file": "test/test_sendfile.py",
        "is_method": False,
        "reproducer_code": """
import tempfile, os, bottle
with tempfile.NamedTemporaryFile(delete=False) as f:
    f.write(b"hello")
    p = f.name
try:
    root, name = os.path.dirname(p), os.path.basename(p)
    bottle.request.environ["HTTP_IF_NONE_MATCH"] = "wrong-etag"
    bottle.request.environ["HTTP_IF_MODIFIED_SINCE"] = "Wed, 21 Oct 2099 07:28:00 GMT"
    r = bottle.static_file(name, root=root, etag="real-etag")
    assert r.status_code == 200, f"got {r.status_code}"
finally:
    bottle.request.environ.pop("HTTP_IF_NONE_MATCH", None)
    bottle.request.environ.pop("HTTP_IF_MODIFIED_SINCE", None)
    os.unlink(p)
""",
    },
    {
        "case_id": "OSS-06",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "f58ca3e814",
        "split": DatasetSplit.VALIDATION,
        "title": "click: Sentinel copy/deepcopy/pickle support",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent fails pickle.loads(pickle.dumps(UNSET)) with ValueError.",
        "target_file": "src/click/_utils.py",
        "target_func": "__reduce_ex__",
        "module_name": "click._utils",
        "test_file": "tests/test_utils/test_sentinel.py",
        "is_method": True,
        "reproducer_code": """
import sys, pickle; sys.path.insert(0, "src")
from click._utils import UNSET
assert pickle.loads(pickle.dumps(UNSET)) is UNSET
""",
    },
    {
        "case_id": "OSS-07",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "07c909f23f",
        "split": DatasetSplit.VALIDATION,
        "title": "click: style() validates color arguments with ValueError",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises TypeError instead of ValueError on unknown color name.",
        "target_file": "src/click/termui.py",
        "target_func": "style",
        "module_name": "click.termui",
        "test_file": "tests/test_utils/test_style.py",
        "is_method": False,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import click
try:
    click.style("x", fg="not_a_color")
    raise AssertionError("expected ValueError")
except ValueError:
    pass
""",
    },
    {
        "case_id": "OSS-09",
        "repo_name": "itsdangerous",
        "repo_url": "https://github.com/pallets/itsdangerous.git",
        "fix_ref": "37f09970fa",
        "split": DatasetSplit.VALIDATION,
        "title": "itsdangerous: TimestampSigner.unsign catches year overflow ValueError",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent leaks ValueError: year must be in 1..9999 instead of raising BadTimeSignature.",
        "target_file": "src/itsdangerous/timed.py",
        "target_func": "unsign",
        "module_name": "itsdangerous.timed",
        "test_file": "tests/test_itsdangerous/test_timed.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
from itsdangerous import TimestampSigner, BadTimeSignature
from itsdangerous.encoding import base64_encode, int_to_bytes
s = TimestampSigner("secret")
huge = base64_encode(int_to_bytes(10**12))
bad = b"hello." + huge + b".badsig"
try:
    s.unsign(bad)
    raise AssertionError("expected BadTimeSignature")
except BadTimeSignature:
    pass
""",
    },
    {
        "case_id": "OSS-12",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "ccae6b9e72",
        "split": DatasetSplit.VALIDATION,
        "title": "pluggy: unregister raises ValueError when plugin and name disagree",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent silently corrupts registry when plugin and name refer to different plugins.",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "unregister",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import pluggy
pm = pluggy.PluginManager("demo")
p1, p2 = object(), object()
pm.register(p1, name="p1")
pm.register(p2, name="p2")
try:
    pm.unregister(plugin=p1, name="p2")
    raise AssertionError("expected ValueError")
except ValueError:
    pass
""",
    },
    {
        "case_id": "OSS-16",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "b1bd8bbeaf",
        "split": DatasetSplit.VALIDATION,
        "title": "bottle: formatting and code cleanup",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Formatting and whitespace cleanup with identical runtime behaviour.",
        "target_file": "bottle.py",
        "target_func": "Bottle",
        "module_name": "bottle",
        "test_file": "test/test_route.py",
        "is_method": False,
        "reproducer_code": "import bottle; app = bottle.Bottle(); app.route('/hi', callback=lambda: 'ok'); assert len(app.routes) == 1",
    },
    {
        "case_id": "OSS-18",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "1ac08db953",
        "split": DatasetSplit.VALIDATION,
        "title": "click: ruff E501 line-too-long wrapping in shell_completion",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Line-wrapping formatting change only.",
        "target_file": "src/click/shell_completion.py",
        "target_func": "PowerShellComplete",
        "module_name": "click.shell_completion",
        "test_file": "tests/test_shell_completion.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import click.shell_completion as sc; assert sc.PowerShellComplete is not None",
    },
    {
        "case_id": "OSS-21",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "59bab5b63d",
        "split": DatasetSplit.VALIDATION,
        "title": "pluggy: improve docstring for HookImpl.kwargnames",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring-only update.",
        "target_file": "src/pluggy/_hooks.py",
        "target_func": "HookImpl",
        "module_name": "pluggy._hooks",
        "test_file": "testing/test_hookcaller.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import pluggy; pm = pluggy.PluginManager('d'); assert pm.project_name == 'd'",
    },
    # ---- HELD_OUT (8 cases: 5 positive, 3 negative) ----
    {
        "case_id": "OSS-04",
        "repo_name": "bottle",
        "repo_url": "https://github.com/bottlepy/bottle.git",
        "fix_ref": "da7e372f21",
        "split": DatasetSplit.HELD_OUT,
        "title": "bottle: Router anonymous route wildcards with filter",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises KeyError: 'anon0' for filtered anonymous wildcard routes.",
        "target_file": "bottle.py",
        "target_func": "add",
        "module_name": "bottle",
        "test_file": "test/test_router.py",
        "is_method": True,
        "reproducer_code": """
import bottle
r = bottle.Router()
r.add("/item/<:int>", "GET", "cb")
target, args = r.match({"PATH_INFO": "/item/42", "REQUEST_METHOD": "GET"})
assert target == "cb" and args == {}, f"got {(target, args)}"
""",
    },
    {
        "case_id": "OSS-08",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "3d5417a4ef",
        "split": DatasetSplit.HELD_OUT,
        "title": "pluggy: subset_hook_caller confused by specname",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent fails to remove plugin from subset_hook_caller when specname is used.",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "subset_hook_caller",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import pluggy
hs = pluggy.HookspecMarker("demo")
hi = pluggy.HookimplMarker("demo")
class Spec:
    @hs
    def myhook(self, x): pass
class P1:
    @hi(specname="myhook")
    def impl1(self, x): return x + 1
class P2:
    @hi(specname="myhook")
    def impl2(self, x): return x + 2
pm = pluggy.PluginManager("demo")
pm.add_hookspecs(Spec)
p1, p2 = P1(), P2()
pm.register(p1)
pm.register(p2)
sub = pm.subset_hook_caller("myhook", [p1])
assert sub(x=10) == [12], f"got {sub(x=10)}"
""",
    },
    {
        "case_id": "OSS-13",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "7e2545f4d9",
        "split": DatasetSplit.HELD_OUT,
        "title": "click: detect option name clash after token_normalize_func",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent silently makes -V unreachable when token_normalize_func=str.lower instead of raising TypeError.",
        "target_file": "src/click/core.py",
        "target_func": "_parse_decls",
        "module_name": "click.core",
        "test_file": "tests/test_options.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import click
@click.command()
@click.option("-v", "--verbose", is_flag=True)
@click.option("-V", "--version", is_flag=True)
def cli(verbose, version): pass
try:
    cli.make_context("cli", [], token_normalize_func=str.lower)
    raise AssertionError("expected TypeError on normalized clash")
except TypeError:
    pass
""",
    },
    {
        "case_id": "OSS-14",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "2e3774328e",
        "split": DatasetSplit.HELD_OUT,
        "title": "pluggy: PluginManager.register(None) returns None instead of TypeError",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises TypeError: plugin must not be None.",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "register",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": """
import sys; sys.path.insert(0, "src")
import pluggy
pm = pluggy.PluginManager("demo")
res = pm.register(None)
assert res is None
""",
    },
    {
        "case_id": "OSS-23",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "e108fa4490",
        "split": DatasetSplit.HELD_OUT,
        "title": "pluggy: skip registered entrypoint plugins without checking truthiness",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent re-loads falsy registered plugin instead of skipping it.",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "load_setuptools_entrypoints",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": """
import sys, importlib.metadata as im; sys.path.insert(0, "src")
import pluggy
class FalsyPlugin:
    def __bool__(self):
        return False
pm = pluggy.PluginManager("demo")
p = FalsyPlugin()
pm.register(p, name="falsy")
class Ep:
    name = "falsy"
    group = "demo"
    def load(self):
        raise AssertionError("should not load already-registered falsy plugin")
class Dist:
    entry_points = [Ep()]
orig = im.distributions
im.distributions = lambda: [Dist()]
try:
    pm.load_setuptools_entrypoints("demo")
finally:
    im.distributions = orig
""",
    },
    {
        "case_id": "OSS-17",
        "repo_name": "itsdangerous",
        "repo_url": "https://github.com/pallets/itsdangerous.git",
        "fix_ref": "876ce6ff93",
        "split": DatasetSplit.HELD_OUT,
        "title": "itsdangerous: mypy/flake8 annotation and lint cleanup",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Static type-checking annotations only; identical runtime behaviour.",
        "target_file": "src/itsdangerous/serializer.py",
        "target_func": "Serializer",
        "module_name": "itsdangerous.serializer",
        "test_file": "tests/test_itsdangerous/test_serializer.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from itsdangerous import URLSafeSerializer; s = URLSafeSerializer('k'); assert s.loads(s.dumps({'a': 1})) == {'a': 1}",
    },
    {
        "case_id": "OSS-22",
        "repo_name": "pluggy",
        "repo_url": "https://github.com/pytest-dev/pluggy.git",
        "fix_ref": "f6490bd6bf",
        "split": DatasetSplit.HELD_OUT,
        "title": "pluggy: docstring correction in _manager.py",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring-only change in add_hookcall_monitoring.",
        "target_file": "src/pluggy/_manager.py",
        "target_func": "add_hookcall_monitoring",
        "module_name": "pluggy._manager",
        "test_file": "testing/test_pluginmanager.py",
        "is_method": True,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import pluggy; pm = pluggy.PluginManager('d'); assert pm.add_hookcall_monitoring(lambda *a: None, lambda *a: None) is not None",
    },
    {
        "case_id": "OSS-24",
        "repo_name": "click",
        "repo_url": "https://github.com/pallets/click.git",
        "fix_ref": "13f075c4bd",
        "split": DatasetSplit.HELD_OUT,
        "title": "click: documentation update after Colorama removal",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring/documentation-only update.",
        "target_file": "src/click/termui.py",
        "target_func": "style",
        "module_name": "click.termui",
        "test_file": "tests/test_utils/test_style.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import click; assert click.style('hi', fg='green') is not None",
    },
)


def build_stage6b_dataset(*, cache_root: Path = OSS_CACHE_ROOT) -> list[Stage6BCase]:
    """Build all 24 external OSS cases with resolved full parent/fix SHAs."""
    cases: list[Stage6BCase] = []
    for spec in _RAW_SPECS:
        repo_dir = ensure_oss_repo(spec["repo_name"], spec["repo_url"], cache_root=cache_root)
        fix_sha = _rev_parse(repo_dir, spec["fix_ref"])
        parent_sha = _rev_parse(repo_dir, f"{fix_sha}^")
        cases.append(
            Stage6BCase(
                case_id=spec["case_id"],
                repo_name=spec["repo_name"],
                repo_url=spec["repo_url"],
                fix_sha=fix_sha,
                parent_sha=parent_sha,
                split=spec["split"],
                title=spec["title"],
                ground_truth=spec["ground_truth"],
                ground_truth_evidence=spec["ground_truth_evidence"],
                target_file=spec["target_file"],
                target_func=spec["target_func"],
                module_name=spec["module_name"],
                test_file=spec.get("test_file"),
                is_method=bool(spec.get("is_method", False)),
                reproducer_code=spec["reproducer_code"],
                tags=(spec["repo_name"], spec["split"].value),
            )
        )
    return cases


def verify_ground_truth_independently(
    cases: list[Stage6BCase],
    *,
    cache_root: Path = OSS_CACHE_ROOT,
) -> dict[str, Any]:
    """Independently execute each case's reproducer on parent_sha and fix_sha."""
    py = sys.executable
    entries: list[dict[str, Any]] = []
    all_ok = True
    for c in cases:
        repo_dir = cache_root / c.repo_name
        outcomes: dict[str, dict[str, Any]] = {}
        for label, rev in (("parent", c.parent_sha), ("fix", c.fix_sha)):
            with tempfile.TemporaryDirectory(prefix=f"s6b_gt_{c.case_id}_{label}_") as td:
                subprocess.run(
                    ["git", "-C", str(repo_dir), "worktree", "add", "--detach", td, rev],
                    check=True,
                    capture_output=True,
                )
                try:
                    proc = subprocess.run(
                        [py, "-c", c.reproducer_code],
                        cwd=td,
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    outcomes[label] = {
                        "exit_code": proc.returncode,
                        "stderr_tail": (proc.stderr or "").strip().splitlines()[-2:],
                    }
                finally:
                    subprocess.run(
                        ["git", "-C", str(repo_dir), "worktree", "remove", "--force", td],
                        check=True,
                        capture_output=True,
                    )
        if c.is_positive_regression():
            verified = outcomes["parent"]["exit_code"] != 0 and outcomes["fix"]["exit_code"] == 0
        else:
            verified = outcomes["parent"]["exit_code"] == 0 and outcomes["fix"]["exit_code"] == 0
        if not verified:
            all_ok = False
        entries.append(
            {
                "case_id": c.case_id,
                "repo": c.repo_name,
                "split": c.split.value,
                "ground_truth": c.ground_truth.value,
                "parent_sha": c.parent_sha,
                "fix_sha": c.fix_sha,
                "verified": verified,
                "parent_outcome": outcomes["parent"],
                "fix_outcome": outcomes["fix"],
            }
        )
    return {"all_verified": all_ok, "total": len(entries), "cases": entries}
