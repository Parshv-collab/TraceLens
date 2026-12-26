# Threat Model & Security Boundaries (v2)

## 1. Explicit Non-Sandbox Disclaimer

**Ordinary subprocess execution (`subprocess.run`) is NOT a security sandbox.**
`ExecutionPolicy.sandbox_claim` is strictly enforced in `tracelens/security.py` to equal:

```text
isolation_only_not_security_sandbox
```

Target code, test suites, mutants, and traced scripts execute with the invoking OS user's filesystem, process, and network permissions. Run TraceLens only on code you are willing to execute locally, or wrap TraceLens itself inside an OS container, microVM, or unprivileged user namespace.

---

## 2. AST-Only Default vs. Opt-In Execution (`ExecutionPolicy`)

In v2, `ExecutionPolicy` (`tracelens/security.py`) separates static/AST inspection from target code execution:
- **Default Policy (`ExecutionPolicy()`)**: `allow_execution=False`, `allow_runtime_tracing=False`, `allow_mutation_execution=False`, `allow_replay_builtins=False`, `sandbox_claim="isolation_only_not_security_sandbox"`.
- **Orchestrator Gate (`run_investigation`)**: In `tracelens/investigate.py`, `run_runtime`, `run_mutation`, and `synth_tests` all default to `False`. If a caller passes an `ExecutionPolicy` with `allow_execution=False` while requesting any execution flag, `run_investigation()` raises `ValueError` before running target code.

---

## 3. Threat Surfaces & v2 Mitigations

| Threat Surface | Mitigation Implemented in v2 | Residual Risk / Limitation |
|---|---|---|
| **Unintended target execution during investigation** | `ExecutionPolicy` defaults to AST-only inspection (`allow_execution=False`); `run_investigation` requires explicit `run_runtime=True`, `run_mutation=True`, or `synth_tests=True`, and supports `--read-only`. | When opted in, target code still runs under the invoking user's OS identity. |
| **Untrusted target execution in parent process** | Runtime tracing (`runtime/tracer.py`), mutation coverage (`mutation/coverage.py`), mutant execution (`mutation/runner.py`), and test synthesis verification (`synthesis/test_synth.py`) run target code in child subprocesses, never in the parent analyzer process. | Child processes share the user's OS account unless externally containerized. |
| **Arbitrary code execution during expression/function replay** | `semantic/replay.py` validates inputs/ASTs against `semantic/grammar.py` / `cfg.py`, runs inside an isolated child process with `ResourceLimits`, and restricts globals to `{}` by default or the explicit `SAFE_REPLAY_BUILTINS` allowlist (`len`, `str`, `int`, `bool`, `list`, `tuple`, `dict`, `set`, `min`, `max`, `abs`, `isinstance`, `range`, and core exception classes) when `allow_safe_builtins=True`. No `import`, `__import__`, `open`, `exec`, or `eval` is exposed in replay builtins. | Python interpreter startup still occurs; extreme CPU/memory expressions rely on `ResourceLimits` timeouts and `RLIMIT_AS`. |
| **Git flag & argument injection** | `validate_git_ref()` rejects empty refs, leading `-`, NUL/whitespace/control characters, `..`, `@{`, `//`, `@`, trailing `.`/`.lock`, and glob/colon metacharacters (`\`, `:`, `?`, `*`, `[`). `validate_rel_path()` rejects NUL/control bytes, absolute paths, Windows drive letters, and `..` segments. All `git` invocations use `shell=False`, `-c` config overrides, and `--` separator. | Requires a trusted `git` binary on `PATH`. |
| **Path traversal & symlink containment** | `safe_resolve_under(root, target_path)` canonicalizes both `root` and `target_path` via `os.path.realpath`, rejects NUL bytes, and enforces `os.path.commonpath([root_real, candidate]) == root_real`. CLI `_validate_output_path()` additionally rejects NUL/control bytes and escaping output symlinks (`os.path.islink`) before writing `--html`, `--pdf`, `--sarif`, or `--out-json`. | Target code executed at runtime can still access OS paths readable by the invoking user. |
| **Host environment credential leakage** | `RedactionPolicy.sanitize_env()` filters `os.environ` to `DEFAULT_ENV_ALLOWLIST` before spawning workers unless overridden. | Explicitly passed `--env` values can be read by target code. |
| **Secret leakage in traces, logs, reports, and graphs** | `RedactionPolicy` (`redact_local`, `redact_text`, `redact_structure` with cycle & `max_depth` guards) and `RedactingFilter` scrub credential-named keys (`DEFAULT_SECRET_NAME_WORDS`) and token regexes (`sk-`, `ghp_`/`gho_`..., `AKIA`, JWT, Bearer, inline `password/secret/token=...`). `redact_preserving_schema()` in `correlation/graph.py` scrubs values and unknown keys while preserving known schema/symbol map keys (`author_date`, `symbols`, `var_types`, etc.). | Custom-formatted secrets under generic variable names may still appear in bounded snapshots if not matched by `DEFAULT_SECRET_PATTERNS`. |
| **HTML XSS & embedded script injection** | `reporting/html_report.py` escapes all dynamic text/attributes via `_esc()` (`html.escape(..., quote=True)`) and sanitizes embedded JSON via `_safe_json_for_script()` (escaping `&`, `<`, `>`, and `</` before placing inside `<script id="tl-summary-data">`). | Assumes a standard compliant browser HTML5 parser. |
| **PDF font/encoding crash or control-char injection** | `reporting/pdf_report.py` normalizes Unicode punctuation/math symbols and encodes text via `_pdf_safe()` (`latin-1`, `errors="replace"`) after applying `RedactionPolicy.redact_text()` / `redact_structure()`. | Non-Latin-1 glyphs outside the replacement map are replaced with `?`. |
| **Corrupt cache or runtime history tampering** | `source/cache.py` (`load_source_cache`) validates `schema_version == SCHEMA_VERSION`, types, and spans, falling back to `{}` on corrupt JSON/schema mismatch and writing atomically via temp file + `os.replace`. `runtime/history.py` writes append-only `run-NNNN.json` in exclusive-create (`"x"`) mode with `record_sha256`, and `load_runs()` isolates corrupt files as `{"corrupt": True, ...}`. | Local filesystem permissions govern `.tracelens/` deletion or modification outside TraceLens. |
| **Resource exhaustion (infinite loops, memory bombs)** | `ResourceLimits` enforces `timeout_s=30.0`, `max_events=2000`, `max_memory_mb=512`, `max_output_bytes=262144`, and `make_posix_rlimit_preexec()` (`RLIMIT_AS`, `RLIMIT_CPU`) on POSIX. Semantic solver repetition is capped by `_MAX_REPEAT_LEN = 100_000` and CFG loops by `max_loop_iterations`. | `RLIMIT_AS` is best-effort and behaves differently on non-POSIX platforms. |
