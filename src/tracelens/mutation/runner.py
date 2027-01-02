"""Isolated mutant execution runner, strict failure classification, and accurate scoring."""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from tracelens.contracts import MutantStatus, MutationResult, MutationSite, SemanticVerdict, VerdictStatus
from tracelens.mutation._fast_exec import ForkedTestRunner, can_use_forked_executor
from tracelens.mutation.coverage import _detect_runner
from tracelens.mutation.operators import check_mutant_equivalence, make_mutant
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec, safe_resolve_under
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS

_PYTEST_COLLECTION_ERROR_RE = re.compile(
    rb"(ERROR collecting|INTERNALERROR>|no tests ran)",
)
_PYTEST_ASSERTION_FAILURE_RE = re.compile(
    rb"(?m)(^E\s+(AssertionError\b|assert\s+|Failed:\s+)|^FAILED\b.*-\s*(assert\s+|AssertionError\b|Failed:)|:\s+(AssertionError|Failed)\s*$)",
)


def default_mutation_jobs() -> int:
    """Bounded safe default parallelism for mutation workers."""
    return max(1, min(4, os.cpu_count() or 1))


def compute_mutation_score(results: list[MutationResult]) -> dict[str, Any]:
    """Compute mutation metrics without conflating crashes/timeouts with assertion kills."""
    counts = {s.value: 0 for s in MutantStatus}
    for r in results:
        counts[r.status.value] += 1
    total = len(results)
    evaluable = total - counts[MutantStatus.UNSUPPORTED.value]
    equivalent = counts[MutantStatus.EQUIVALENT.value]
    killed = counts[MutantStatus.KILLED.value]
    crashed = counts[MutantStatus.CRASHED.value]
    timeout = counts[MutantStatus.TIMEOUT.value]
    equiv_excl_denom = evaluable - equivalent
    return {
        "total": total,
        "evaluable": evaluable,
        "equivalent": equivalent,
        "counts": counts,
        "assertion_killed_score": round(100.0 * killed / evaluable, 1) if evaluable else 0.0,
        "equivalent_excluded_score": (
            round(100.0 * killed / equiv_excl_denom, 1) if equiv_excl_denom > 0 else 0.0
        ),
        "non_passing_rate": round(100.0 * (killed + crashed + timeout) / evaluable, 1) if evaluable else 0.0,
    }


def _classify_failure(runner: str, returncode: int, out_bytes: bytes) -> tuple[MutantStatus, str]:
    """Strictly separate verified test assertion failures (KILLED) from crashes (CRASHED)."""
    policy = RedactionPolicy()
    text = out_bytes.decode("utf-8", errors="replace").strip()
    summary_line = policy.redact_text(text.splitlines()[-1]) if text else f"exit {returncode}"

    if runner == "pytest":
        if returncode in (2, 3, 4, 5) or _PYTEST_COLLECTION_ERROR_RE.search(out_bytes):
            return MutantStatus.CRASHED, f"pytest collection/internal error (rc={returncode}): {summary_line}"
        if returncode == 1 and _PYTEST_ASSERTION_FAILURE_RE.search(out_bytes):
            return MutantStatus.KILLED, f"pytest assertion/raises failure: {summary_line}"
        return MutantStatus.CRASHED, f"pytest unhandled runtime crash (rc={returncode}): {summary_line}"

    if b"FAIL:" in out_bytes and b"AssertionError" in out_bytes:
        return MutantStatus.KILLED, f"unittest assertion failure: {summary_line}"
    return MutantStatus.CRASHED, f"unittest error/crash (rc={returncode}): {summary_line}"


def _format_covering_tests(tests: tuple[str, ...] | str) -> str:
    if tests == "ALL":
        return "ALL tests (import-time site)"
    if not tests:
        return "no covering tests"
    if len(tests) <= 3:
        return ", ".join(tests)
    return f"{', '.join(tests[:3])} (+{len(tests) - 3} more)"


def _build_survived_explanation(
    site: MutationSite,
    mut_seg: str,
    tests: tuple[str, ...] | str,
    verdict: SemanticVerdict | None,
) -> str:
    cov_desc = _format_covering_tests(tests)
    base = (
        f"Mutant at {site.file}:{site.lineno} ({site.kind}: {site.orig_src!r} -> {mut_seg!r}) "
        f"survived under [{cov_desc}]."
    )
    if verdict is None:
        return f"{base} Covering tests passed without assertion failure (semantic_check not enabled)."
    if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
        witness_desc = ", ".join(f"{k}={v!r}" for k, v in sorted(verdict.verified_witness.items()))
        replay_note = ""
        if verdict.replay_outcome is not None:
            ro = verdict.replay_outcome
            old_v = ro.old_exception or ro.old_value_repr
            new_v = ro.new_exception or ro.new_value_repr
            replay_note = f" (old -> {old_v}, mutant -> {new_v})"
        return (
            f"{base} Semantic engine confirmed divergence with verified witness "
            f"{{{witness_desc}}}{replay_note}; add a test covering this witness."
        )
    return f"{base} Semantic status: {verdict.status.value} ({verdict.reason})."


def _mutant_env_and_args(
    work_dir: str,
    tests_dir: str,
    src: str,
    runner: str,
    tests: tuple[str, ...] | str,
    worker_id: int = 0,
    cache_root: str | None = None,
) -> tuple[dict[str, str], list[str]]:
    pp = os.pathsep.join(os.path.join(work_dir, d) for d in (".", tests_dir, src))
    env = RedactionPolicy().sanitize_env(overrides={"PYTHONPATH": pp})
    if runner == "pytest":
        cache_opts = (
            ["-o", f"cache_dir={os.path.join(cache_root, f'pytest_cache_{worker_id}')}"]
            if cache_root
            else []
        )
        target_args = [tests_dir] if (tests == "ALL" or len(tests) > 300) else list(tests)
        return env, ["-x", "-q", "--no-header", *cache_opts, *target_args]
    top = "." if os.path.isfile(os.path.join(work_dir, tests_dir, "__init__.py")) else tests_dir
    disc = ["discover", "-f", "-s", tests_dir, "-t", top]
    return env, (disc if (tests == "ALL" or len(tests) > 300) else ["-f", *tests])


def _run_one(
    work_dir: str,
    tests_dir: str,
    item_file: str,
    site: MutationSite | None,
    tests: tuple[str, ...] | str,
    orig_text: str,
    timeout: float,
    src: str = ".",
    semantic_check: bool = False,
    runner: str = "unittest",
    *,
    filter_equivalent_mutants: bool = False,
    assumptions: Any = None,
    worker_id: int = 0,
    cache_root: str | None = None,
    precomputed_verdict: SemanticVerdict | None = None,
    run_semantic_inline: bool = True,
    fast_runner: ForkedTestRunner | None = None,
) -> MutationResult | tuple[str, str]:
    t0 = time.monotonic()
    if site is not None:
        res = make_mutant(orig_text, site)
        if res is None:
            return MutationResult(
                site=site,
                mut_src_segment="",
                status=MutantStatus.UNSUPPORTED,
                attributed_tests=tests,
                detail="Mutant failed site verification, AST unparse, or compile().",
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        mut_src, mut_seg, _expr_old, _expr_new = res
    else:
        mut_src, mut_seg = orig_text, "control"

    verdict: SemanticVerdict | None = precomputed_verdict
    if site is not None and verdict is None and run_semantic_inline and (semantic_check or filter_equivalent_mutants):
        verdict = check_mutant_equivalence(orig_text, site, assumptions=assumptions)

    if site is not None and verdict is not None and verdict.status == VerdictStatus.EQUIVALENT and (filter_equivalent_mutants or not tests):
        return MutationResult(
            site=site,
            mut_src_segment=mut_seg,
            status=MutantStatus.EQUIVALENT,
            attributed_tests=tests,
            detail=f"Proven equivalent by {verdict.solver_backend}",
            semantic_verdict=verdict,
            explanation=(
                f"Mutant at {site.file}:{site.lineno} ({site.kind}: {site.orig_src!r} -> {mut_seg!r}) "
                f"proven semantically equivalent: {verdict.reason}"
            ),
            equivalent_reason=verdict.reason,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    if site is not None and not tests:
        return MutationResult(
            site=site,
            mut_src_segment=mut_seg,
            status=MutantStatus.UNCOVERED,
            attributed_tests=(),
            detail="No test executed this line during baseline coverage.",
            semantic_verdict=verdict,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    assert site is None or site.file
    rel = site.file if site is not None else item_file
    target = safe_resolve_under(work_dir, rel) if rel else ""
    policy = RedactionPolicy()
    env, args = _mutant_env_and_args(
        work_dir, tests_dir, src, runner, tests, worker_id=worker_id, cache_root=cache_root
    )
    lim = ResourceLimits(timeout_s=timeout, max_memory_mb=512)

    try:
        if target and site is not None:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(mut_src)
        fast_res = fast_runner.run(args, timeout_s=timeout) if fast_runner is not None else None
        if fast_res is not None:
            returncode, out_bytes = fast_res
        else:
            from tracelens._frozen import python_module_cmd

            cmd = python_module_cmd(runner, *args)
            proc = subprocess.run(
                cmd,
                cwd=work_dir,
                env=env,
                capture_output=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                preexec_fn=make_posix_rlimit_preexec(lim),
                check=False,
            )
            returncode = proc.returncode
            out_bytes = proc.stdout + proc.stderr
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if site is None:
            if returncode == 0:
                return ("ok", "")
            raw = out_bytes.decode("utf-8", "replace").strip()
            lines = raw.splitlines()
            return ("fail", policy.redact_text(lines[-1]) if lines else str(returncode))

        if returncode == 0:
            if verdict is not None and verdict.status == VerdictStatus.EQUIVALENT:
                return MutationResult(
                    site=site,
                    mut_src_segment=mut_seg,
                    status=MutantStatus.EQUIVALENT,
                    attributed_tests=tests,
                    detail=f"Proven equivalent by {verdict.solver_backend}",
                    semantic_verdict=verdict,
                    explanation=(
                        f"Mutant at {site.file}:{site.lineno} ({site.kind}: {site.orig_src!r} -> {mut_seg!r}) "
                        f"proven semantically equivalent: {verdict.reason}"
                    ),
                    equivalent_reason=verdict.reason,
                    duration_ms=elapsed_ms,
                )
            return MutationResult(
                site=site,
                mut_src_segment=mut_seg,
                status=MutantStatus.SURVIVED,
                attributed_tests=tests,
                detail=f"Survived under {_format_covering_tests(tests)}",
                semantic_verdict=verdict,
                explanation=_build_survived_explanation(site, mut_seg, tests, verdict),
                duration_ms=elapsed_ms,
            )

        status, detail = _classify_failure(runner, returncode, out_bytes)
        return MutationResult(
            site=site,
            mut_src_segment=mut_seg,
            status=status,
            attributed_tests=tests,
            detail=detail,
            semantic_verdict=verdict,
            duration_ms=elapsed_ms,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if site is None:
            return ("fail", "control run timed out")
        return MutationResult(
            site=site,
            mut_src_segment=mut_seg,
            status=MutantStatus.TIMEOUT,
            attributed_tests=tests,
            detail=f"Mutant execution exceeded timeout ({timeout:.1f}s).",
            semantic_verdict=verdict,
            duration_ms=elapsed_ms,
        )
    finally:
        if target and site is not None:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(orig_text)


def run_mutants(
    root: str,
    tests_dir: str,
    items: list[tuple[MutationSite, tuple[str, ...] | str]],
    originals: dict[str, str],
    timeout: float,
    jobs: int = 1,
    src: str = ".",
    semantic_check: bool = False,
    runner: str = "auto",
    *,
    workers: int | None = None,
    filter_equivalent_mutants: bool = False,
    assumptions: Any = None,
) -> list[MutationResult]:
    """Execute mutant items in isolated temporary worker copies with deterministic ordering."""
    if not items:
        return []
    root_abs = os.path.realpath(root)
    safe_resolve_under(root_abs, tests_dir)
    safe_resolve_under(root_abs, src)
    chosen = _detect_runner(root_abs, tests_dir, runner)

    if not any(t for _, t in items):
        return [
            _run_one(
                root_abs,
                tests_dir,
                s.file,
                s,
                t,
                originals[s.file],
                timeout,
                src,
                semantic_check,
                chosen,
                filter_equivalent_mutants=filter_equivalent_mutants,
                assumptions=assumptions,
            )  # type: ignore[return-value]
            for s, t in items
        ]

    requested_jobs = workers if workers is not None else jobs
    n = max(1, min(requested_jobs, len(items)))
    def ignore(path, names):
        return [
            x for x in names if x in SKIP_DIRS or (path == root_abs and x in ROOT_SKIP)
        ]

    with tempfile.TemporaryDirectory(prefix="tl_mut_") as tmp:
        q: queue.Queue[tuple[int, str]] = queue.Queue()
        worker_dirs = [shutil.copytree(root_abs, os.path.join(tmp, f"w{i}"), ignore=ignore) for i in range(n)]
        use_fork = can_use_forked_executor()
        lim = ResourceLimits(timeout_s=timeout, max_memory_mb=512)
        executors: list[ForkedTestRunner | None] = [
            ForkedTestRunner(
                chosen,
                wdir,
                _mutant_env_and_args(wdir, tests_dir, src, chosen, "ALL", wid, tmp)[0],
                lim,
            )
            if use_fork
            else None
            for wid, wdir in enumerate(worker_dirs)
        ]
        for wid, wdir in enumerate(worker_dirs):
            q.put((wid, wdir))

        try:
            ctrl = _run_one(
                worker_dirs[0],
                tests_dir,
                "",
                None,
                "ALL",
                "",
                timeout,
                src,
                False,
                chosen,
                worker_id=0,
                cache_root=tmp,
                fast_runner=executors[0],
            )
            if ctrl != ("ok", ""):
                raise RuntimeError(f"Control run failed in temporary copy: {ctrl[1]}")

            def task(pair: tuple[MutationSite, tuple[str, ...] | str]) -> MutationResult:
                s, t = pair
                wid, wdir = q.get()
                try:
                    res = _run_one(
                        wdir,
                        tests_dir,
                        s.file,
                        s,
                        t,
                        originals[s.file],
                        timeout,
                        src,
                        False,
                        chosen,
                        filter_equivalent_mutants=filter_equivalent_mutants,
                        assumptions=assumptions,
                        worker_id=wid,
                        cache_root=tmp,
                        precomputed_verdict=precomputed.get(id(s)),
                        run_semantic_inline=False,
                        fast_runner=executors[wid],
                    )
                    assert isinstance(res, MutationResult)
                    return res
                finally:
                    q.put((wid, wdir))

            precomputed: dict[int, SemanticVerdict | None] = {}
            if filter_equivalent_mutants:
                if n > 1 and len(items) > 4:
                    with ThreadPoolExecutor(max_workers=n) as eq_pool:
                        eq_vals = list(
                            eq_pool.map(
                                lambda pair: check_mutant_equivalence(
                                    originals[pair[0].file], pair[0], assumptions=assumptions
                                ),
                                items,
                            )
                        )
                    for (s, _t), eq_v in zip(items, eq_vals):
                        precomputed[id(s)] = eq_v
                else:
                    for s, _t in items:
                        precomputed[id(s)] = check_mutant_equivalence(
                            originals[s.file], s, assumptions=assumptions
                        )

            with ThreadPoolExecutor(max_workers=n) as pool:
                results = list(pool.map(task, items))
        finally:
            for ex in executors:
                if ex is not None:
                    ex.close()

        if semantic_check or filter_equivalent_mutants:
            enriched: list[MutationResult] = []
            for r in results:
                if r.semantic_verdict is None and r.status in (MutantStatus.SURVIVED, MutantStatus.UNCOVERED):
                    verdict = precomputed.get(id(r.site))
                    if verdict is None and not filter_equivalent_mutants:
                        verdict = check_mutant_equivalence(originals[r.site.file], r.site, assumptions=assumptions)
                    if verdict is not None:
                        if verdict.status == VerdictStatus.EQUIVALENT:
                            enriched.append(
                                MutationResult(
                                    site=r.site,
                                    mut_src_segment=r.mut_src_segment,
                                    status=MutantStatus.EQUIVALENT,
                                    attributed_tests=r.attributed_tests,
                                    detail=f"Proven equivalent by {verdict.solver_backend}",
                                    semantic_verdict=verdict,
                                    explanation=(
                                        f"Mutant at {r.site.file}:{r.site.lineno} ({r.site.kind}: "
                                        f"{r.site.orig_src!r} -> {r.mut_src_segment!r}) proven semantically "
                                        f"equivalent: {verdict.reason}"
                                    ),
                                    equivalent_reason=verdict.reason,
                                    duration_ms=r.duration_ms,
                                    evidence_id=r.evidence_id,
                                )
                            )
                            continue
                        new_expl = (
                            _build_survived_explanation(r.site, r.mut_src_segment, r.attributed_tests, verdict)
                            if r.status == MutantStatus.SURVIVED
                            else r.explanation
                        )
                        enriched.append(
                            MutationResult(
                                site=r.site,
                                mut_src_segment=r.mut_src_segment,
                                status=r.status,
                                attributed_tests=r.attributed_tests,
                                detail=r.detail,
                                semantic_verdict=verdict,
                                explanation=new_expl,
                                equivalent_reason=r.equivalent_reason,
                                duration_ms=r.duration_ms,
                                evidence_id=r.evidence_id,
                            )
                        )
                        continue
                enriched.append(r)
            return enriched
        return results
