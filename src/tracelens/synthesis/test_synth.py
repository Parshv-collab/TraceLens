"""Auto-synthesize and closed-loop verify regression and mutant-killing tests."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Sequence

from tracelens.contracts import (
    MutantStatus,
    MutationResult,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.mutation._fast_exec import ForkedTestRunner, can_use_forked_executor
from tracelens.mutation.operators import find_sites, make_mutant
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec, safe_resolve_under
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS


@dataclass(frozen=True)
class SynthesizedTest:
    """A synthesized test generated from a verified witness."""

    name: str
    file: str
    lineno: int
    function_name: str
    witness: dict[str, Any]
    code: str
    framework: str
    verified_passes_original: bool
    verified_kills_mutant: bool


@dataclass(frozen=True)
class _CallableSpec:
    class_name: str | None
    func_name: str
    params: tuple[str, ...]
    init_params: tuple[str, ...]
    init_all_params: tuple[str, ...]
    method_kind: str  # "function" | "instance" | "staticmethod" | "classmethod" | "property"
    lineno: int
    end_lineno: int
    posonly: tuple[str, ...] = ()

    @property
    def qualname(self) -> str:
        return f"{self.class_name}.{self.func_name}" if self.class_name else self.func_name


def _decorator_names(fn: ast.FunctionDef) -> set[str]:
    names: set[str] = set()
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
    return names


def _extract_init_params(cls_node: ast.ClassDef) -> tuple[tuple[str, ...], tuple[str, ...]]:
    for item in cls_node.body:
        if isinstance(item, ast.FunctionDef) and item.name == "__init__":
            all_pos = [a.arg for a in item.args.posonlyargs + item.args.args]
            if all_pos and all_pos[0] == "self":
                all_pos = all_pos[1:]
            num_defaults = len(item.args.defaults)
            required_count = max(0, len(all_pos) - num_defaults)
            required = tuple(all_pos[:required_count])
            return required, tuple(all_pos)
    return (), ()


def _discover_callables(src: str) -> list[_CallableSpec]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []

    specs: list[_CallableSpec] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            if node.args.vararg or node.args.kwarg or node.args.kwonlyargs:
                continue
            params = tuple(a.arg for a in node.args.posonlyargs + node.args.args)
            posonly = tuple(a.arg for a in node.args.posonlyargs)
            end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
            specs.append(
                _CallableSpec(
                    class_name=None,
                    func_name=node.name,
                    params=params,
                    init_params=(),
                    init_all_params=(),
                    method_kind="function",
                    lineno=node.lineno,
                    end_lineno=end_ln,
                    posonly=posonly,
                )
            )
        elif isinstance(node, ast.ClassDef):
            req_init, all_init = _extract_init_params(node)
            for item in node.body:
                if not isinstance(item, ast.FunctionDef) or item.name == "__init__":
                    continue
                if item.args.vararg or item.args.kwarg or item.args.kwonlyargs:
                    continue
                decs = _decorator_names(item)
                raw_params = [a.arg for a in item.args.posonlyargs + item.args.args]
                raw_posonly = [a.arg for a in item.args.posonlyargs]
                if "staticmethod" in decs:
                    mkind = "staticmethod"
                    mparams = tuple(raw_params)
                elif "classmethod" in decs:
                    mkind = "classmethod"
                    mparams = tuple(raw_params[1:] if raw_params and raw_params[0] == "cls" else raw_params)
                elif "property" in decs:
                    mkind = "property"
                    mparams = tuple(raw_params[1:] if raw_params and raw_params[0] == "self" else raw_params)
                else:
                    mkind = "instance"
                    mparams = tuple(raw_params[1:] if raw_params and raw_params[0] == "self" else raw_params)
                mposonly = tuple(p for p in raw_posonly if p in mparams)
                end_ln = getattr(item, "end_lineno", item.lineno) or item.lineno
                specs.append(
                    _CallableSpec(
                        class_name=node.name,
                        func_name=item.name,
                        params=mparams,
                        init_params=req_init,
                        init_all_params=all_init,
                        method_kind=mkind,
                        lineno=item.lineno,
                        end_lineno=end_ln,
                        posonly=mposonly,
                    )
                )
    return specs


def _find_enclosing_callable(src: str, lineno: int) -> _CallableSpec | None:
    candidates = [s for s in _discover_callables(src) if s.lineno <= lineno <= s.end_lineno]
    if not candidates:
        return None
    return max(candidates, key=lambda s: s.lineno)


def _resolve_init_kwargs(
    spec: _CallableSpec,
    witness: dict[str, Any],
    class_init_args: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if spec.method_kind not in ("instance", "property"):
        return {}
    if class_init_args:
        if spec.class_name and isinstance(class_init_args.get(spec.class_name), dict):
            cand = dict(class_init_args[spec.class_name])
            if all(p in cand for p in spec.init_params):
                return cand
        flat = {k: v for k, v in class_init_args.items() if k in spec.init_all_params}
        if flat and all(p in flat for p in spec.init_params):
            return flat
    if isinstance(witness.get("self"), dict):
        cand = dict(witness["self"])
        if all(p in cand for p in spec.init_params):
            return cand
    if spec.init_params and all(p in witness for p in spec.init_params):
        return {p: witness[p] for p in spec.init_params}
    if not spec.init_params:
        return {}
    return None


def _module_name_from_rel(rel_path: str, src_dir: str = ".") -> str:
    norm = rel_path.replace(os.sep, "/")
    if src_dir != "." and norm.startswith(src_dir.strip("/") + "/"):
        norm = norm[len(src_dir.strip("/")) + 1 :]
    if norm.endswith(".py"):
        norm = norm[:-3]
    if norm.endswith("/__init__"):
        norm = norm[:-9]
    return norm.replace("/", ".")


def _rel_path_from_module(mod_name: str, src_dir: str = ".") -> str:
    rel = mod_name.replace(".", "/") + ".py"
    if src_dir != ".":
        return os.path.join(src_dir.strip("/"), rel).replace(os.sep, "/")
    return rel


def _is_literal_repr(val_repr: str) -> bool:
    try:
        ast.literal_eval(val_repr)
        return True
    except Exception:
        return False


def _eval_callable_in_subprocess(
    work_dir: str,
    mod_name: str,
    spec: _CallableSpec,
    init_kw: dict[str, Any],
    method_kw: dict[str, Any],
    src_dir: str = ".",
) -> tuple[bool, str | None, str | None, str | None]:
    """Run callable in isolated subprocess; returns (ok, repr_val, type_name, exc_type)."""
    script = (
        "import importlib, json, sys\n"
        "p = json.loads(sys.argv[1])\n"
        "try:\n"
        "    m = importlib.import_module(p['mod'])\n"
        "    if p['cls']:\n"
        "        klass = getattr(m, p['cls'])\n"
        "        if p['mkind'] in ('staticmethod', 'classmethod'):\n"
        "            fn = getattr(klass, p['fn'])\n"
        "        else:\n"
        "            inst = klass(**p['init_kw'])\n"
        "            fn = getattr(inst, p['fn'])\n"
        "    else:\n"
        "        fn = getattr(m, p['fn'])\n"
        "    if p['mkind'] == 'property':\n"
        "        v = fn\n"
        "    else:\n"
        "        v = fn(*p['pos'], **p['kw'])\n"
        "    print(json.dumps({'ok': True, 'repr': repr(v), 'type': type(v).__name__}))\n"
        "except BaseException as e:\n"
        "    print(json.dumps({'ok': False, 'exc': type(e).__name__}))\n"
    )
    pp = os.pathsep.join(os.path.join(work_dir, d) for d in (".", src_dir))
    env = RedactionPolicy().sanitize_env(overrides={"PYTHONPATH": pp})
    lim = ResourceLimits(timeout_s=5.0, max_memory_mb=256)
    payload = {
        "mod": mod_name,
        "cls": spec.class_name,
        "fn": spec.func_name,
        "mkind": spec.method_kind,
        "init_kw": init_kw,
        "pos": [method_kw[p] for p in spec.params if p in spec.posonly],
        "kw": {p: method_kw[p] for p in spec.params if p not in spec.posonly},
    }
    from tracelens._frozen import python_script_cmd
    proc = subprocess.run(
        python_script_cmd(script, json.dumps(payload), isolated=False),
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=lim.timeout_s,
        stdin=subprocess.DEVNULL,
        preexec_fn=make_posix_rlimit_preexec(lim),
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return False, None, None, "SubprocessError"
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    return bool(data["ok"]), data.get("repr"), data.get("type"), data.get("exc")


def _synth_test_env_and_args(
    work_dir: str, test_file: str, framework: str, src_dir: str
) -> tuple[dict[str, str], list[str]]:
    pp = os.pathsep.join(os.path.join(work_dir, d) for d in (".", src_dir))
    cache_dir = os.path.join(work_dir, "_tl_synth_cache")
    env = RedactionPolicy().sanitize_env(overrides={"PYTHONPATH": pp})
    if framework == "pytest":
        args = ["-q", "--no-header", "-o", f"cache_dir={cache_dir}/pytest", test_file]
    else:
        args = [test_file]
    return env, args


def _run_test_file(
    work_dir: str,
    test_file: str,
    framework: str,
    src_dir: str,
    *,
    fast_runner: ForkedTestRunner | None = None,
) -> bool:
    env, args = _synth_test_env_and_args(work_dir, test_file, framework, src_dir)
    lim = ResourceLimits(timeout_s=10.0, max_memory_mb=512)
    if fast_runner is not None:
        fast_res = fast_runner.run(args, timeout_s=lim.timeout_s)
        if fast_res is not None:
            return fast_res[0] == 0
    from tracelens._frozen import python_module_cmd
    cmd = python_module_cmd(framework, *args)
    proc = subprocess.run(
        cmd,
        cwd=work_dir,
        env=env,
        capture_output=True,
        timeout=lim.timeout_s,
        stdin=subprocess.DEVNULL,
        preexec_fn=make_posix_rlimit_preexec(lim),
        check=False,
    )
    return proc.returncode == 0


def _sanitize_ident(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", text)


def _build_test_code(
    mod_name: str,
    spec: _CallableSpec,
    init_kw: dict[str, Any],
    method_kw: dict[str, Any],
    ok: bool,
    expected_repr: str | None,
    exc_name: str | None,
    test_name: str,
    framework: str,
) -> str | None:
    posonly_args = [f"{method_kw[p]!r}" for p in spec.params if p in spec.posonly and p in method_kw]
    kw_args = [f"{p}={method_kw[p]!r}" for p in spec.params if p not in spec.posonly and p in method_kw]
    call_args = ", ".join([*posonly_args, *kw_args])
    if spec.class_name is None:
        imp_line = f"from {mod_name} import {spec.func_name}"
        setup_lines: list[str] = []
        call_expr = f"{spec.func_name}({call_args})"
    elif spec.method_kind in ("staticmethod", "classmethod"):
        imp_line = f"from {mod_name} import {spec.class_name}"
        setup_lines = []
        call_expr = f"{spec.class_name}.{spec.func_name}({call_args})"
    else:
        imp_line = f"from {mod_name} import {spec.class_name}"
        init_args = ", ".join(f"{k}={v!r}" for k, v in init_kw.items())
        setup_lines = [f"obj = {spec.class_name}({init_args})"]
        if spec.method_kind == "property":
            call_expr = f"obj.{spec.func_name}"
        else:
            call_expr = f"obj.{spec.func_name}({call_args})"

    if ok and expected_repr is not None:
        if not _is_literal_repr(expected_repr):
            return None
        if framework == "pytest":
            lines = [*(f"    {s}" for s in setup_lines), f"    assert {call_expr} == {expected_repr}"]
        else:
            lines = [*(f"        {s}" for s in setup_lines), f"        self.assertEqual({call_expr}, {expected_repr})"]
    elif not ok and exc_name and exc_name != "SubprocessError":
        if framework == "pytest":
            lines = [
                "    import pytest",
                *(f"    {s}" for s in setup_lines),
                f"    with pytest.raises({exc_name}):",
                f"        {call_expr}",
            ]
        else:
            lines = [
                *(f"        {s}" for s in setup_lines),
                f"        with self.assertRaises({exc_name}):",
                f"            {call_expr}",
            ]
    else:
        return None

    body = "\n".join(lines)
    if framework == "pytest":
        return f"{imp_line}\n\n\ndef {test_name}():\n{body}\n"
    return (
        f"import unittest\n{imp_line}\n\n\n"
        f"class Test_{test_name}(unittest.TestCase):\n    def {test_name}(self):\n{body}\n"
    )


def synthesize_tests_from_mutations(
    root: str,
    originals: dict[str, str],
    results: list[MutationResult],
    framework: str = "pytest",
    src_dir: str = ".",
    class_init_args: dict[str, Any] | None = None,
) -> list[SynthesizedTest]:
    """Generate and closed-loop verify tests for surviving mutants with DIFFERENT witnesses."""
    root_abs = os.path.realpath(root)
    synthesized: list[SynthesizedTest] = []
    def ignore(path, names):
        return [
            x for x in names if x in SKIP_DIRS or (path == root_abs and x in ROOT_SKIP)
        ]

    candidates = [
        r
        for r in results
        if r.status == MutantStatus.SURVIVED
        and r.semantic_verdict is not None
        and r.semantic_verdict.status == VerdictStatus.DIFFERENT
        and r.semantic_verdict.verified_witness is not None
    ]
    if not candidates:
        return []

    with tempfile.TemporaryDirectory(prefix="tl_synth_") as tmp:
        work_dir = os.path.join(tmp, "repo")
        shutil.copytree(root_abs, work_dir, ignore=ignore)
        fast_runner: ForkedTestRunner | None = None
        if can_use_forked_executor():
            s_env, _ = _synth_test_env_and_args(work_dir, "", framework, src_dir)
            fast_runner = ForkedTestRunner(
                framework, work_dir, s_env, ResourceLimits(timeout_s=10.0, max_memory_mb=512)
            )

        try:
            for idx, mr in enumerate(candidates, 1):
                rel = mr.site.file
                orig_src = originals.get(rel)
                if not orig_src:
                    continue
                spec = _find_enclosing_callable(orig_src, mr.site.lineno)
                if spec is None:
                    continue
                witness = dict(mr.semantic_verdict.verified_witness or {})
                if not all(p in witness for p in spec.params):
                    continue
                init_kw = _resolve_init_kwargs(spec, witness, class_init_args)
                if init_kw is None:
                    continue

                mod_name = _module_name_from_rel(rel, src_dir)
                method_kw = {p: witness[p] for p in spec.params}
                ok, expected_repr, _type_name, exc_name = _eval_callable_in_subprocess(
                    work_dir, mod_name, spec, init_kw, method_kw, src_dir
                )
                test_name = f"test_synthesized_{_sanitize_ident(spec.qualname)}_line_{mr.site.lineno}_{idx}"
                code = _build_test_code(
                    mod_name, spec, init_kw, method_kw, ok, expected_repr, exc_name, test_name, framework
                )
                if code is None:
                    continue

                synth_rel = f"_tracelens_synth_{idx}.py"
                synth_path = os.path.join(work_dir, synth_rel)
                with open(synth_path, "w", encoding="utf-8") as fh:
                    fh.write(code)

                passes_orig = _run_test_file(
                    work_dir, synth_rel, framework, src_dir, fast_runner=fast_runner
                )
                kills_mut = False
                mut_res = make_mutant(orig_src, mr.site)
                if passes_orig and mut_res is not None:
                    target = safe_resolve_under(work_dir, rel)
                    try:
                        with open(target, "w", encoding="utf-8") as fh:
                            fh.write(mut_res[0])
                        kills_mut = not _run_test_file(
                            work_dir, synth_rel, framework, src_dir, fast_runner=fast_runner
                        )
                    finally:
                        with open(target, "w", encoding="utf-8") as fh:
                            fh.write(orig_src)

                if os.path.exists(synth_path):
                    os.remove(synth_path)

                synthesized.append(
                    SynthesizedTest(
                        name=test_name,
                        file=rel,
                        lineno=mr.site.lineno,
                        function_name=spec.qualname,
                        witness=witness,
                        code=code,
                        framework=framework,
                        verified_passes_original=passes_orig,
                        verified_kills_mutant=kills_mut,
                    )
                )
        finally:
            if fast_runner is not None:
                fast_runner.close()

    return synthesized


def _write_module_in_temp(work_dir: str, mod_name: str, source: str, src_dir: str = ".") -> str:
    parts = mod_name.split(".")
    base = os.path.join(work_dir, src_dir) if src_dir != "." else work_dir
    cur = base
    for pkg in parts[:-1]:
        cur = os.path.join(cur, pkg)
        os.makedirs(cur, exist_ok=True)
        init_file = os.path.join(cur, "__init__.py")
        if not os.path.exists(init_file):
            pathlib.Path(init_file).write_text("", encoding="utf-8")
    os.makedirs(cur, exist_ok=True)
    mod_file = os.path.join(cur, f"{parts[-1]}.py")
    pathlib.Path(mod_file).write_text(source, encoding="utf-8")
    return os.path.relpath(mod_file, work_dir).replace(os.sep, "/")


def _resolve_callable_for_verdict(
    src: str,
    witness: dict[str, Any],
    *,
    function_name: str | None = None,
    class_name: str | None = None,
    lineno: int = 1,
) -> _CallableSpec | None:
    specs = _discover_callables(src)
    if not specs:
        return None

    target_cls = class_name
    target_fn = function_name
    if target_fn and "." in target_fn and target_cls is None:
        target_cls, target_fn = target_fn.split(".", 1)

    if target_fn:
        matches = [
            s
            for s in specs
            if s.func_name == target_fn and (target_cls is None or s.class_name == target_cls)
        ]
        if matches:
            for m in matches:
                if all(p in witness for p in m.params):
                    return m
            return matches[0]

    enc = _find_enclosing_callable(src, lineno)
    if enc is not None and all(p in witness for p in enc.params):
        return enc

    param_matches = [s for s in specs if all(p in witness for p in s.params)]
    if param_matches:
        return max(param_matches, key=lambda s: len(s.params))
    return None


def synthesize_regression_tests_from_verdicts(
    verdicts: Sequence[SemanticVerdict],
    module_name: str,
    *,
    root: str | None = None,
    function_name: str | None = None,
    class_name: str | None = None,
    file: str | None = None,
    lineno: int = 1,
    old_source: str | None = None,
    new_source: str | None = None,
    framework: str = "pytest",
    src_dir: str = ".",
    class_init_args: dict[str, Any] | None = None,
) -> list[SynthesizedTest]:
    """Generate closed-loop verified regression tests directly from semantic verdicts."""
    candidates = [
        v for v in verdicts if v.status == VerdictStatus.DIFFERENT and v.verified_witness is not None
    ]
    if not candidates:
        return []

    synthesized: list[SynthesizedTest] = []
    rel_guess = file or _rel_path_from_module(module_name, src_dir)

    with tempfile.TemporaryDirectory(prefix="tl_synth_v_") as tmp:
        work_dir = os.path.join(tmp, "repo")
        if root is not None:
            root_abs = os.path.realpath(root)
            def ignore(path, names):
                return [
                            x for x in names if x in SKIP_DIRS or (path == root_abs and x in ROOT_SKIP)
                        ]
            shutil.copytree(root_abs, work_dir, ignore=ignore)
            target_path = safe_resolve_under(work_dir, rel_guess)
            if os.path.isfile(target_path):
                disk_source = pathlib.Path(target_path).read_text(encoding="utf-8", errors="replace")
            elif old_source is not None:
                rel_guess = _write_module_in_temp(work_dir, module_name, old_source, src_dir)
                target_path = safe_resolve_under(work_dir, rel_guess)
                disk_source = old_source
            elif new_source is not None:
                rel_guess = _write_module_in_temp(work_dir, module_name, new_source, src_dir)
                target_path = safe_resolve_under(work_dir, rel_guess)
                disk_source = new_source
            else:
                return []
        else:
            os.makedirs(work_dir, exist_ok=True)
            oracle_src = old_source if old_source is not None else new_source
            if oracle_src is None:
                return []
            rel_guess = _write_module_in_temp(work_dir, module_name, oracle_src, src_dir)
            target_path = safe_resolve_under(work_dir, rel_guess)
            disk_source = oracle_src

        # Decide reference vs contrasting source for closed-loop verification.
        contrast_source: str | None = None
        if old_source is not None and new_source is not None:
            if disk_source.strip() == new_source.strip():
                contrast_source = old_source
            else:
                contrast_source = new_source

        fast_runner: ForkedTestRunner | None = None
        if can_use_forked_executor():
            s_env, _ = _synth_test_env_and_args(work_dir, "", framework, src_dir)
            fast_runner = ForkedTestRunner(
                framework, work_dir, s_env, ResourceLimits(timeout_s=10.0, max_memory_mb=512)
            )

        try:
            for idx, verdict in enumerate(candidates, 1):
                witness = dict(verdict.verified_witness or {})
                spec = _resolve_callable_for_verdict(
                    disk_source,
                    witness,
                    function_name=function_name,
                    class_name=class_name,
                    lineno=lineno,
                )
                if spec is None or not all(p in witness for p in spec.params):
                    continue
                init_kw = _resolve_init_kwargs(spec, witness, class_init_args)
                if init_kw is None:
                    continue

                method_kw = {p: witness[p] for p in spec.params}
                ok, expected_repr, _type_name, exc_name = _eval_callable_in_subprocess(
                    work_dir, module_name, spec, init_kw, method_kw, src_dir
                )
                test_name = f"test_regression_{_sanitize_ident(spec.qualname)}_line_{spec.lineno}_{idx}"
                code = _build_test_code(
                    module_name, spec, init_kw, method_kw, ok, expected_repr, exc_name, test_name, framework
                )
                if code is None:
                    continue

                synth_rel = f"_tracelens_reg_{idx}.py"
                synth_path = os.path.join(work_dir, synth_rel)
                pathlib.Path(synth_path).write_text(code, encoding="utf-8")

                passes_orig = _run_test_file(
                    work_dir, synth_rel, framework, src_dir, fast_runner=fast_runner
                )
                kills_contrast = False
                if passes_orig and contrast_source is not None:
                    try:
                        pathlib.Path(target_path).write_text(contrast_source, encoding="utf-8")
                        kills_contrast = not _run_test_file(
                            work_dir, synth_rel, framework, src_dir, fast_runner=fast_runner
                        )
                    finally:
                        pathlib.Path(target_path).write_text(disk_source, encoding="utf-8")

                if os.path.exists(synth_path):
                    os.remove(synth_path)

                synthesized.append(
                    SynthesizedTest(
                        name=test_name,
                        file=rel_guess,
                        lineno=spec.lineno,
                        function_name=spec.qualname,
                        witness=witness,
                        code=code,
                        framework=framework,
                        verified_passes_original=passes_orig,
                        verified_kills_mutant=kills_contrast,
                    )
                )
        finally:
            if fast_runner is not None:
                fast_runner.close()

    return synthesized


def synthesize_targeted_mutants_from_witness(
    src: str,
    witness: dict[str, Any],
    *,
    rel_path: str = "target_mod.py",
    function_name: str | None = None,
    class_name: str | None = None,
    lines: set[int] | None = None,
    root: str | None = None,
    module_name: str | None = None,
    src_dir: str = ".",
    class_init_args: dict[str, Any] | None = None,
) -> list[MutationResult]:
    """Find mutants in src whose behaviour diverges from original on the given semantic witness."""
    if not witness:
        return []

    target_spec: _CallableSpec | None = None
    if function_name is not None:
        target_spec = _resolve_callable_for_verdict(
            src, witness, function_name=function_name, class_name=class_name
        )
        if target_spec is None:
            return []
        if lines is None:
            lines = set(range(target_spec.lineno, target_spec.end_lineno + 1))

    sites = find_sites(src, lines=lines, rel_path=rel_path)
    if not sites:
        return []

    mod_name = module_name or _module_name_from_rel(rel_path, src_dir)
    targeted: list[MutationResult] = []

    with tempfile.TemporaryDirectory(prefix="tl_twit_") as tmp:
        work_dir = os.path.join(tmp, "repo")
        if root is not None:
            root_abs = os.path.realpath(root)
            def ignore(path, names):
                return [
                            x for x in names if x in SKIP_DIRS or (path == root_abs and x in ROOT_SKIP)
                        ]
            shutil.copytree(root_abs, work_dir, ignore=ignore)
            target_file = safe_resolve_under(work_dir, rel_path)
            pathlib.Path(target_file).write_text(src, encoding="utf-8")
        else:
            os.makedirs(work_dir, exist_ok=True)
            rel_written = _write_module_in_temp(work_dir, mod_name, src, src_dir)
            target_file = safe_resolve_under(work_dir, rel_written)

        orig_cache: dict[tuple[str | None, str], tuple[bool, str | None, str | None, str | None]] = {}

        for site in sites:
            spec = target_spec or _find_enclosing_callable(src, site.lineno)
            if spec is None or not all(p in witness for p in spec.params):
                continue
            init_kw = _resolve_init_kwargs(spec, witness, class_init_args)
            if init_kw is None:
                continue

            mut_res = make_mutant(src, site)
            if mut_res is None:
                continue
            mut_src, mut_seg, expr_old, expr_new = mut_res
            method_kw = {p: witness[p] for p in spec.params}

            cache_key = (spec.class_name, spec.func_name)
            if cache_key not in orig_cache:
                orig_cache[cache_key] = _eval_callable_in_subprocess(
                    work_dir, mod_name, spec, init_kw, method_kw, src_dir
                )
            o_ok, o_repr, o_type, o_exc = orig_cache[cache_key]

            try:
                pathlib.Path(target_file).write_text(mut_src, encoding="utf-8")
                m_ok, m_repr, m_type, m_exc = _eval_callable_in_subprocess(
                    work_dir, mod_name, spec, init_kw, method_kw, src_dir
                )
            finally:
                pathlib.Path(target_file).write_text(src, encoding="utf-8")

            if o_ok != m_ok:
                diverged = True
            elif o_ok:
                diverged = (o_repr != m_repr) or (o_type != m_type)
            else:
                diverged = o_exc != m_exc

            if not diverged:
                continue

            replay = ReplayOutcome(
                inputs=dict(witness),
                old_value_repr=o_repr if o_ok else None,
                new_value_repr=m_repr if m_ok else None,
                old_exception=o_exc if not o_ok else None,
                new_exception=m_exc if not m_ok else None,
                diverged=True,
            )
            verdict = SemanticVerdict(
                expr_old=expr_old or site.orig_src,
                expr_new=expr_new or mut_seg,
                status=VerdictStatus.DIFFERENT,
                reason="Distinguishing semantic witness verified against mutant in isolated Python subprocess.",
                solver_backend="witness-replay",
                solver_candidate=dict(witness),
                verified_witness=dict(witness),
                replay_outcome=replay,
            )
            old_out = o_exc if not o_ok else o_repr
            new_out = m_exc if not m_ok else m_repr
            targeted.append(
                MutationResult(
                    site=site,
                    mut_src_segment=mut_seg,
                    status=MutantStatus.SURVIVED,
                    attributed_tests=(),
                    detail="Witness-exposed targeted mutant",
                    semantic_verdict=verdict,
                    explanation=(
                        f"Targeted mutant at {site.file}:{site.lineno} ({site.kind}: {site.orig_src!r} -> {mut_seg!r}) "
                        f"diverges on witness {witness!r}: original -> {old_out}, mutant -> {new_out}."
                    ),
                )
            )

    return targeted


def render_test_file(
    tests: list[SynthesizedTest], framework: str = "pytest", *, include_unverified: bool = False,
) -> str:
    """Render verified synthesized tests into a single Python test file.

    By default only tests that pass the original and kill the contrasting revision
    are rendered. Pass `include_unverified=True` to render explicit unverified tests.
    """
    header = (
        '"""Auto-synthesized regression tests generated and verified by TraceLens."""\n\n'
        + ("import unittest\n\n" if framework == "unittest" else "")
    )
    if include_unverified:
        selected = [t for t in tests if t.verified_passes_original]
    else:
        selected = [t for t in tests if t.verified_passes_original and t.verified_kills_mutant]
    chunks = [t.code for t in selected]
    footer = '\n\nif __name__ == "__main__":\n    unittest.main()\n' if framework == "unittest" else ""
    return header + "\n\n".join(chunks) + footer
