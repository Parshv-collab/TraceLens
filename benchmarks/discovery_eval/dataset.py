"""27-case unfamiliar-OSS benchmark dataset spanning DC-1..DC-8 across Dev, Val, and HeldOut.

Zero overlap with Stage 6-6D repositories (excludes bottle, click, itsdangerous,
markupsafe, more-itertools, packaging, pluggy, python-tabulate, sqlparse, tomli).
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from benchmarks.discovery_eval.models import (
    ChallengeCategory,
    DiscoveryEvalCase,
    EvalSplit,
    GroundTruthKind,
)

DISCOVERY_EVAL_CACHE_ROOT = Path("/tmp/discovery_eval_oss")

EXCLUDED_STAGE6_REPOS: frozenset[str] = frozenset(
    {
        "bottle",
        "click",
        "itsdangerous",
        "markupsafe",
        "more-itertools",
        "packaging",
        "pluggy",
        "python-tabulate",
        "sqlparse",
        "tomli",
    }
)


def _rev_parse(repo_dir: Path, rev: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", rev], text=True).strip()


def ensure_eval_repo(repo_name: str, repo_url: str, *, cache_root: Path = DISCOVERY_EVAL_CACHE_ROOT) -> Path:
    """Return local cached clone directory, cloning shallowly only if absent."""
    if repo_name in EXCLUDED_STAGE6_REPOS:
        raise ValueError(f"Repository {repo_name!r} overlaps Stage 6-6D and is forbidden.")
    cache_root.mkdir(parents=True, exist_ok=True)
    target = cache_root / repo_name
    if (target / ".git").is_dir():
        return target
    subprocess.run(["git", "clone", "--depth=250", repo_url, str(target)], check=True, capture_output=True)
    return target


_RAW_CASES: tuple[dict[str, Any], ...] = (
    # ======================== DISCOVERY-DEV (8 cases) ========================
    {
        "case_id": "DEV-01",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC1_PACKAGE_IMPORTS,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "7dff08fcb7fb40d2772728bb8d8a76b5beff3200",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "marshmallow: TimeDelta._deserialize raises ValueError instead of ValidationError on NaN",
        "target_file": "src/marshmallow/fields.py",
        "target_symbol": "TimeDelta._deserialize",
        "module_subpath": "src",
        "gt_evidence": "Parent raises raw ValueError instead of marshmallow ValidationError on NaN.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); "
            "from marshmallow import fields, ValidationError\n"
            "f = fields.TimeDelta()\n"
            "try:\n    f._deserialize(float('nan'), 'd', {})\n"
            "except ValidationError:\n    pass\n"
            "except Exception as e:\n    raise SystemExit(1)\n"
        ),
    },
    {
        "case_id": "DEV-02",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC2_ZERO_TEST,
        "repo_name": "jmespath",
        "repo_url": "https://github.com/jmespath/jmespath.py.git",
        "fix_sha": "a18b003225cfd96dec784be9f4da03075025b3af",
        "direction": "fix_to_parent",
        "strip_tests": True,
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "jmespath: Functions._func_avg crashes with ZeroDivisionError on empty array (zero tests)",
        "target_file": "jmespath/functions.py",
        "target_symbol": "Functions._func_avg",
        "gt_evidence": "Parent raises ZeroDivisionError on empty list []; fix returns None.",
        "gt_reproducer": "import jmespath; assert jmespath.search('avg(@)', []) is None",
    },
    {
        "case_id": "DEV-03",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC3_CONSTANTS_CALLERS,
        "repo_name": "jmespath",
        "repo_url": "https://github.com/jmespath/jmespath.py.git",
        "fix_sha": "4a521f877596fbd22abad0f9a021c879aa97f900",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "jmespath: REVERSE_TYPES_MAP null entry changed breaks caller type lookup",
        "target_file": "jmespath/functions.py",
        "target_symbol": "REVERSE_TYPES_MAP",
        "gt_evidence": "REVERSE_TYPES_MAP['null'] became ('None',) instead of ('NoneType',).",
        "gt_reproducer": (
            "from jmespath.functions import REVERSE_TYPES_MAP\n"
            "assert 'NoneType' in REVERSE_TYPES_MAP['null']\n"
        ),
    },
    {
        "case_id": "DEV-04",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC4_STATEFUL_OBJECTS,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "ffe21c44d3f7de9c7a89870c8cf1fd7aa583a2ae",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "cachetools: Cache.__init__ ignores falsey custom getsizeof callable",
        "target_file": "src/cachetools/__init__.py",
        "target_symbol": "Cache.__init__",
        "module_subpath": "src",
        "gt_evidence": "Falsey getsizeof container dropped due to truthiness check instead of `is not None`.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools import Cache\n"
            "class GS:\n    def __bool__(self): return False\n    def __call__(self, x): return 1\n"
            "gs = GS(); c = Cache(10, getsizeof=gs); assert c.getsizeof is gs\n"
        ),
    },
    {
        "case_id": "DEV-05",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC5_DECORATORS_ASYNC,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "cea3d44f40683832b88b792b84f4a91be032f7ad",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION,
        "title": "marshmallow: refactor Schema._deserialize index_errors local var",
        "target_file": "src/marshmallow/schema.py",
        "target_symbol": "Schema._deserialize",
        "module_subpath": "src",
        "gt_evidence": "Behavior-preserving variable inline refactor.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src')\n"
            "from marshmallow import Schema, fields\n"
            "class S(Schema):\n    x = fields.Int()\nassert S().load({'x': '2'}) == {'x': 2}\n"
        ),
    },
    {
        "case_id": "DEV-06",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC6_DYNAMIC_PACKAGE,
        "repo_name": "defusedxml",
        "repo_url": "https://github.com/tiran/defusedxml.git",
        "fix_sha": "35ebedca6fb072b25a177d5446f9a1bf176d581a",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "defusedxml: dynamic ElementTree.ParseError class identity mismatch",
        "target_file": "defusedxml/ElementTree.py",
        "target_symbol": "_get_py3_cls",
        "gt_evidence": "defusedxml.ElementTree.ParseError != xml.etree.ElementTree.ParseError in parent.",
        "gt_reproducer": (
            "import xml.etree.ElementTree as std_et, defusedxml.ElementTree as def_et\n"
            "assert def_et.ParseError is std_et.ParseError\n"
        ),
    },
    {
        "case_id": "DEV-07",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC7_ERROR_INTENT,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "4ee186c10924ef9125f2464f2ad608d3de32ced0",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION_VALIDATION,
        "title": "tenacity: wait_chain rejects empty strategy list with intentional ValueError",
        "target_file": "tenacity/wait.py",
        "target_symbol": "wait_chain.__init__",
        "gt_evidence": "Intentional explicit `raise ValueError(...)` validation on empty wait_chain().",
        "gt_reproducer": (
            "from tenacity.wait import wait_chain, wait_none\n"
            "w = wait_chain(wait_none()); assert w is not None\n"
        ),
    },
    {
        "case_id": "DEV-08",
        "split": EvalSplit.DEV,
        "category": ChallengeCategory.DC8_HONEST_ABSTENTION,
        "repo_name": "furl",
        "repo_url": "https://github.com/gruns/furl.git",
        "fix_sha": "c2a8f2004b55800508a2be3f7d98501769b73962",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ABSTAIN,
        "title": "furl: missing external dependency `six` requires honest abstention",
        "target_file": "furl/furl.py",
        "target_symbol": "Path.__truediv__",
        "gt_evidence": "Package imports third-party `six` unavailable in isolated environment.",
        "gt_reproducer": (
            "try:\n    import six\n    raise SystemExit(1)\nexcept ImportError:\n    pass\n"
        ),
    },
    # ======================== DISCOVERY-VAL (8 cases) ========================
    {
        "case_id": "VAL-01",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC1_PACKAGE_IMPORTS,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "902f99c4151d1f0c4c3b8e8dfbafc7b6a76aeaa6",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "marshmallow: validate.URL rejects fragment after empty path",
        "target_file": "src/marshmallow/validate.py",
        "target_symbol": "URL._regex",
        "module_subpath": "src",
        "gt_evidence": "Parent rejects valid URL `https://example.com#frag`.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from marshmallow.validate import URL\n"
            "assert URL()('https://example.com#frag') == 'https://example.com#frag'\n"
        ),
    },
    {
        "case_id": "VAL-02",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC2_ZERO_TEST,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "213446e8f5f73ca0d20e22ec8ee38b1f75a45434",
        "direction": "fix_to_parent",
        "strip_tests": True,
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "tenacity: after_log crashes with TypeError when seconds_since_start is None (zero tests)",
        "target_file": "tenacity/after.py",
        "target_symbol": "after_log",
        "gt_evidence": "Parent raises TypeError formatting None with `%s` spec.",
        "gt_reproducer": (
            "import logging, tenacity; from tenacity.after import after_log\n"
            "st = tenacity.RetryCallState(tenacity.Retrying(), lambda: 1, (), {})\n"
            "after_log(logging.getLogger('t'), logging.INFO)(st)\n"
        ),
    },
    {
        "case_id": "VAL-03",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC3_CONSTANTS_CALLERS,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "d6690dc06a0beebef9d91018d31fe42db11c2640",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION,
        "title": "tenacity: BaseAction ClassVar typing and dead wait check refactor",
        "target_file": "tenacity/__init__.py",
        "target_symbol": "BaseAction",
        "gt_evidence": "ClassVar type annotation and always-true guard cleanup preserve behaviour.",
        "gt_reproducer": (
            "import tenacity\n"
            "@tenacity.retry(stop=tenacity.stop_after_attempt(2))\n"
            "def ok(): return 7\nassert ok() == 7\n"
        ),
    },
    {
        "case_id": "VAL-04",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC4_STATEFUL_OBJECTS,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "bcf9e8176ebe16da58751fce971c98ffe045ede1",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "cachetools: RRCache.popitem raises wrong exception for custom choice on empty cache",
        "target_file": "src/cachetools/__init__.py",
        "target_symbol": "RRCache.popitem",
        "module_subpath": "src",
        "gt_evidence": "Parent calls custom choice([]) failing instead of checking emptiness for KeyError.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools import RRCache\n"
            "def bad_choice(seq):\n    if not seq: raise ValueError('non-empty required')\n    return seq[0]\n"
            "c = RRCache(2, choice=bad_choice)\n"
            "try:\n    c.popitem()\n    raise SystemExit(1)\n"
            "except KeyError:\n    pass\n"
        ),
    },
    {
        "case_id": "VAL-05",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC5_DECORATORS_ASYNC,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "868c60b80cd84273bf15a8b3f5c2026776728e5f",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "tenacity: BaseRetrying.__iter__ / AsyncRetrying.__aiter__ ignore enabled=False",
        "target_file": "tenacity/__init__.py",
        "target_symbol": "BaseRetrying.__iter__",
        "gt_evidence": "Parent loops through full stop/retry schedule when enabled=False.",
        "gt_reproducer": (
            "import tenacity\nattempts = 0\n"
            "try:\n"
            "    for a in tenacity.Retrying(enabled=False, stop=tenacity.stop_after_attempt(3), wait=tenacity.wait_none()):\n"
            "        with a:\n"
            "            attempts += 1\n"
            "            raise RuntimeError('x')\n"
            "except RuntimeError:\n    pass\n"
            "except Exception:\n    raise SystemExit(1)\n"
            "assert attempts == 1\n"
        ),
    },
    {
        "case_id": "VAL-06",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC6_DYNAMIC_PACKAGE,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "6be363b0439bd213dd5ea4cb0c0c184bf616232a",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION,
        "title": "tenacity: docstring typo cleanup in dynamic BaseRetrying module",
        "target_file": "tenacity/__init__.py",
        "target_symbol": "BaseRetrying",
        "gt_evidence": "Comment/docstring text only.",
        "gt_reproducer": (
            "import tenacity\n"
            "@tenacity.retry(stop=tenacity.stop_after_attempt(1))\n"
            "def f(): return 1\nassert f() == 1\n"
        ),
    },
    {
        "case_id": "VAL-07",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC7_ERROR_INTENT,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "6eeb340a01deab5b79c65d1a468893aa9f6c894f",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION_VALIDATION,
        "title": "cachetools: @cachedmethod rejects non-callable decorator targets with explicit TypeError",
        "target_file": "src/cachetools/__init__.py",
        "target_symbol": "cachedmethod",
        "module_subpath": "src",
        "gt_evidence": "Intentional TypeError check prevents misusing @cachedmethod on property/classmethod.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools import cachedmethod\n"
            "class C:\n    @cachedmethod(lambda s: {})\n    def m(self, x): return x + 1\n"
            "assert C().m(2) == 3\n"
        ),
    },
    {
        "case_id": "VAL-08",
        "split": EvalSplit.VAL,
        "category": ChallengeCategory.DC8_HONEST_ABSTENTION,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "bcf9e8176ebe16da58751fce971c98ffe045ede1",
        "direction": "fix_to_parent",
        "static_only": True,
        "ground_truth": GroundTruthKind.ABSTAIN,
        "title": "cachetools: RRCache.popitem evaluated under allow_execution=False abstains honestly",
        "target_file": "src/cachetools/__init__.py",
        "target_symbol": "RRCache.popitem",
        "module_subpath": "src",
        "gt_evidence": "Execution disabled by policy; must report UNSUPPORTED/UNKNOWN without running code.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools import RRCache\n"
            "assert RRCache(2) is not None\n"
        ),
    },
    # ======================== DISCOVERY-HELDOUT (11 cases — SEALED) ========================
    {
        "case_id": "HO-01",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC1_PACKAGE_IMPORTS,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "020756edf239727e62c210e7f8d470c5e4efa51f",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "marshmallow: _TemporalField._deserialize crashes with OverflowError on far timestamps",
        "target_file": "src/marshmallow/fields.py",
        "target_symbol": "_TemporalField._deserialize",
        "module_subpath": "src",
        "gt_evidence": "Parent raises raw OverflowError instead of ValidationError on timestamp overflow.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); "
            "from marshmallow import fields, ValidationError\n"
            "f = fields.DateTime(format='rfc')\n"
            "try:\n    f._deserialize('1 Jan 2020 11111111111111:00:00', 'dt', {})\n"
            "except ValidationError:\n    pass\n"
            "except OverflowError:\n    raise SystemExit(1)\n"
        ),
    },
    {
        "case_id": "HO-02",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC1_PACKAGE_IMPORTS,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "324f387b023d5f94cab847f6ce702f684e908700",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION,
        "title": "marshmallow: docstring-only updates preserving package semantics",
        "target_file": "src/marshmallow/schema.py",
        "target_symbol": "Schema",
        "module_subpath": "src",
        "gt_evidence": "Docstring wording fixes only across src/marshmallow.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from marshmallow import Schema, fields\n"
            "class S(Schema):\n    a = fields.Str()\nassert S().load({'a': 'ok'}) == {'a': 'ok'}\n"
        ),
    },
    {
        "case_id": "HO-03",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC2_ZERO_TEST,
        "repo_name": "jmespath",
        "repo_url": "https://github.com/jmespath/jmespath.py.git",
        "fix_sha": "373c6401ebefe30821a3e416e64b5650ba369983",
        "direction": "fix_to_parent",
        "strip_tests": True,
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "jmespath: min_by / max_by crash with ValueError on empty array (zero tests)",
        "target_file": "jmespath/functions.py",
        "target_symbol": "Functions._func_min_by",
        "gt_evidence": "Parent calls min([])/max([]) without emptiness guard.",
        "gt_reproducer": "import jmespath; assert jmespath.search('min_by(@, &a)', []) is None",
    },
    {
        "case_id": "HO-04",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC2_ZERO_TEST,
        "repo_name": "marshmallow",
        "repo_url": "https://github.com/marshmallow-code/marshmallow.git",
        "fix_sha": "5761beab3985d654d712f9326e08bfb2e2ec9c4c",
        "direction": "fix_to_parent",
        "strip_tests": True,
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "marshmallow: Pluck._field_data_key treats empty data_key='' as falsy (zero tests)",
        "target_file": "src/marshmallow/fields.py",
        "target_symbol": "Pluck._field_data_key",
        "module_subpath": "src",
        "gt_evidence": "Parent returns self.field_name instead of '' when data_key == ''.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from marshmallow import Schema, fields\n"
            "class Child(Schema):\n    name = fields.Str(data_key='')\n"
            "class Parent(Schema):\n    c = fields.Pluck(Child, 'name')\n"
            "assert Parent().dump({'c': {'name': 'bob'}}) == {'c': 'bob'}\n"
        ),
    },
    {
        "case_id": "HO-05",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC3_CONSTANTS_CALLERS,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "949dcfa6c0a4f0109dbbd019ff58208a580d185b",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "tenacity: module-global _HAS_TORNADO constant snapshot diverges from live module global",
        "target_file": "tenacity/__init__.py",
        "target_symbol": "_HAS_TORNADO",
        "gt_evidence": "Setting tenacity.tornado = None caused AttributeError in @retry caller due to static global.",
        "gt_reproducer": (
            "import sys, types\n"
            "t_mod = types.ModuleType('tornado'); g_mod = types.ModuleType('tornado.gen')\n"
            "g_mod.is_coroutine_function = lambda f: False; g_mod.sleep = lambda x: None\n"
            "g_mod.coroutine = lambda f: f; g_mod.Return = Exception; t_mod.gen = g_mod\n"
            "c_mod = types.ModuleType('tornado.concurrent'); c_mod.Future = object\n"
            "sys.modules['tornado'] = t_mod; sys.modules['tornado.gen'] = g_mod\n"
            "sys.modules['tornado.concurrent'] = c_mod\n"
            "import tenacity\ntenacity.tornado = None\n"
            "@tenacity.retry()\ndef ok(): return 1\nassert ok() == 1\n"
        ),
    },
    {
        "case_id": "HO-06",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC4_STATEFUL_OBJECTS,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "c650fb45204635f07910948d5fc59a8c551ffdda",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "tenacity: wait_exponential threshold formula underflows when multiplier > max",
        "target_file": "tenacity/wait.py",
        "target_symbol": "wait_exponential.__call__",
        "gt_evidence": "math.log(max/multiplier) triggers division/domain underflow for large exponent.",
        "gt_reproducer": (
            "import tenacity\n"
            "st = tenacity.RetryCallState(tenacity.Retrying(), lambda: 1, (), {})\n"
            "st.attempt_number = 1\n"
            "w = tenacity.wait_exponential(multiplier=1e300, max=1e-100)\n"
            "assert w(st) == 1e-100\n"
        ),
    },
    {
        "case_id": "HO-07",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC4_STATEFUL_OBJECTS,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "38c135da402066f4177bdd052d02dc37e362a254",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION,
        "title": "cachetools: _HashedTuple tuple hashing performance refactor",
        "target_file": "src/cachetools/keys.py",
        "target_symbol": "_HashedTuple",
        "module_subpath": "src",
        "gt_evidence": "Using built-in tuple.__hash__ preserves equality and hash semantics.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools.keys import hashkey\n"
            "assert hashkey(1, 'a', b=2) == hashkey(1, 'a', b=2)\n"
            "assert hash(hashkey(1, 'a', b=2)) == hash(hashkey(1, 'a', b=2))\n"
        ),
    },
    {
        "case_id": "HO-08",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC5_DECORATORS_ASYNC,
        "repo_name": "tenacity",
        "repo_url": "https://github.com/jd/tenacity.git",
        "fix_sha": "26f719dc73d3c5612b9c1b8d18a7883837790ad8",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ACTIONABLE_DIVERGENCE,
        "title": "tenacity: Retrying.__call__ & AsyncRetrying.__call__ bypass enabled=False",
        "target_file": "tenacity/__init__.py",
        "target_symbol": "Retrying.__call__",
        "gt_evidence": "Parent wraps exception in RetryError even when enabled=False.",
        "gt_reproducer": (
            "import tenacity\ndef boom(): raise RuntimeError('orig')\n"
            "r = tenacity.Retrying(enabled=False, stop=tenacity.stop_after_attempt(1))\n"
            "try:\n    r(boom)\nexcept RuntimeError:\n    pass\nexcept Exception:\n    raise SystemExit(1)\n"
        ),
    },
    {
        "case_id": "HO-09",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC6_DYNAMIC_PACKAGE,
        "repo_name": "attrs",
        "repo_url": "https://github.com/python-attrs/attrs.git",
        "fix_sha": "85d9c2cbc6d45b7ef2f853bc32f926c8a3e1b6fc",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.CONFIRMED_REGRESSION,
        "title": "attrs: optional() crashes with TypeError when wrapped converter has string annotation",
        "target_file": "src/attr/converters.py",
        "target_symbol": "optional",
        "module_subpath": "src",
        "gt_evidence": "Parent evaluates `'int' | None` causing TypeError inside package annotation extractor.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from attr import converters\n"
            "def conv(v: 'int') -> 'int': return int(v)\n"
            "assert converters.optional(conv)('3') == 3\n"
        ),
    },
    {
        "case_id": "HO-10",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC7_ERROR_INTENT,
        "repo_name": "cachetools",
        "repo_url": "https://github.com/tkem/cachetools.git",
        "fix_sha": "fd503adb7d1da7aa600230ffd7340ae2f23b0cd2",
        "direction": "parent_to_fix",
        "ground_truth": GroundTruthKind.NON_REGRESSION_VALIDATION,
        "title": "cachetools: _Unbound.__call__ intentionally rejects None receiver with TypeError",
        "target_file": "src/cachetools/_descriptor.py",
        "target_symbol": "_Unbound.__call__",
        "module_subpath": "src",
        "gt_evidence": "Explicit validation guard `if obj is None: raise TypeError(...)`.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src'); from cachetools import Cache, cachedmethod\n"
            "class C:\n    def __init__(self): self.c = Cache(4)\n"
            "    @cachedmethod(lambda s: s.c)\n    def fn(self, x): return x\n"
            "try:\n    C.fn(None, 1); raise SystemExit(1)\nexcept TypeError:\n    pass\n"
        ),
    },
    {
        "case_id": "HO-11",
        "split": EvalSplit.HELD_OUT,
        "category": ChallengeCategory.DC8_HONEST_ABSTENTION,
        "repo_name": "humanize",
        "repo_url": "https://github.com/python-humanize/humanize.git",
        "fix_sha": "0a06a3d4a12113cd5f3d0df0cfbb3e27d92499eb",
        "direction": "fix_to_parent",
        "ground_truth": GroundTruthKind.ABSTAIN,
        "title": "humanize: missing build-generated _version.py module requires honest abstention",
        "target_file": "src/humanize/lists.py",
        "target_symbol": "natural_list",
        "module_subpath": "src",
        "gt_evidence": "Unbuilt git checkout lacks generated _version.py; sandbox import must abstain.",
        "gt_reproducer": (
            "import sys; sys.path.insert(0, 'src')\n"
            "try:\n    import humanize; raise SystemExit(1)\nexcept ImportError:\n    pass\n"
        ),
    },
)


def build_discovery_eval_dataset(
    *,
    splits: tuple[EvalSplit, ...] = (EvalSplit.DEV, EvalSplit.VAL, EvalSplit.HELD_OUT),
    cache_root: Path = DISCOVERY_EVAL_CACHE_ROOT,
) -> list[DiscoveryEvalCase]:
    """Resolve exact full SHAs for every requested split of the 27-case benchmark."""
    repo_dirs: dict[str, Path] = {}
    out: list[DiscoveryEvalCase] = []
    wanted = set(splits)
    for spec in _RAW_CASES:
        if spec["split"] not in wanted:
            continue
        rname = spec["repo_name"]
        if rname not in repo_dirs:
            repo_dirs[rname] = ensure_eval_repo(rname, spec["repo_url"], cache_root=cache_root)
        rdir = repo_dirs[rname]
        fix_sha = _rev_parse(rdir, spec["fix_sha"])
        parent_sha = _rev_parse(rdir, f"{fix_sha}^")
        base_sha, head_sha = (fix_sha, parent_sha) if spec["direction"] == "fix_to_parent" else (parent_sha, fix_sha)
        out.append(
            DiscoveryEvalCase(
                case_id=spec["case_id"],
                split=spec["split"],
                category=spec["category"],
                repo_name=rname,
                repo_url=spec["repo_url"],
                base_sha=base_sha,
                head_sha=head_sha,
                ground_truth=spec["ground_truth"],
                title=spec["title"],
                target_file=spec["target_file"],
                target_symbol=spec["target_symbol"],
                gt_evidence=spec["gt_evidence"],
                gt_reproducer=spec["gt_reproducer"],
                strip_tests=bool(spec.get("strip_tests", False)),
                static_only=bool(spec.get("static_only", False)),
                module_subpath=str(spec.get("module_subpath", ".")),
                tags=(spec["split"].value, spec["category"].value, rname),
            )
        )
    return out


def verify_eval_ground_truth(
    cases: list[DiscoveryEvalCase],
    *,
    cache_root: Path = DISCOVERY_EVAL_CACHE_ROOT,
) -> dict[str, Any]:
    """Independently execute each case's Python ground-truth check on base and head commits."""
    py = sys.executable
    rows: list[dict[str, Any]] = []
    all_ok = True
    for c in cases:
        rdir = cache_root / c.repo_name
        outcomes: dict[str, int] = {}
        for label, sha in (("base", c.base_sha), ("head", c.head_sha)):
            with tempfile.TemporaryDirectory(prefix=f"deval_gt_{c.case_id}_{label}_") as td:
                subprocess.run(["git", "-C", str(rdir), "worktree", "add", "--detach", td, sha], check=True, capture_output=True)
                try:
                    proc = subprocess.run([py, "-c", c.gt_reproducer], cwd=td, capture_output=True, text=True, timeout=10)
                    outcomes[label] = proc.returncode
                except subprocess.TimeoutExpired:
                    outcomes[label] = 124
                finally:
                    subprocess.run(["git", "-C", str(rdir), "worktree", "remove", "--force", td], check=True, capture_output=True)
        if c.is_positive():
            ok = outcomes["base"] == 0 and outcomes["head"] != 0
        elif c.ground_truth in (GroundTruthKind.NON_REGRESSION, GroundTruthKind.NON_REGRESSION_VALIDATION, GroundTruthKind.ABSTAIN):
            ok = outcomes["head"] == 0 and (c.ground_truth == GroundTruthKind.ABSTAIN or outcomes["base"] == 0)
        else:
            ok = False
        if not ok:
            all_ok = False
        rows.append({"case_id": c.case_id, "split": c.split.value, "verified": ok, **outcomes})
    return {"all_verified": all_ok, "total": len(rows), "cases": rows}
