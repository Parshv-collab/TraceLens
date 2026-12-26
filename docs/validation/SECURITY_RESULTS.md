# Security & Reliability Validation Results

Raw outputs saved in [perf_and_security.json](artifacts/perf_and_security.json) and platform security suite `tests/test_security.py`.

| Check | Result | Evidence |
|---|---|---|
| Path traversal (`../../etc/passwd`) | **PASS** | `safe_resolve_under()` raises `ValueError` |
| Symlink escape outside project root | **PASS** | `safe_resolve_under()` resolves `realpath` and rejects outside symlink (`symlink_escape_blocked: true`) |
| Git flag injection (`--upload-pack=evil`) | **PASS** | `changed_lines()` rejects `-` prefix (`RuntimeError`) |
| Secret variable & token redaction | **PASS** | `api_key` suppressed from `var_snapshots`; `sk-`, `ghp_`, JWT scrubbed in `RedactionPolicy` & `RedactingFilter` |
| Host env credential scrubbing | **PASS** | `sanitize_env()` strips non-allowlisted vars (`AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`) |
| Subprocess replay isolation (`__import__('os')`) | **PASS** | Blocked by grammar (`UNSUPPORTED`) and fails with `NameError` under `{"__builtins__": {}}` |
| Child-process timeout enforcement | **PASS** | `while True: pass` terminated at `1.0s` (`exit=-1`, `Insufficient evidence` on compare) |
| Corrupt history JSON handling | **PASS** | `compare` returns `Insufficient evidence` (`rc=0`) without crashing |
| HTML XSS escaping | **PASS** | `<script>alert('xss')</script>` escaped to `&lt;script&gt;...` (`html_xss_escaped: true`) |
| SARIF v2.1.0 schema output | **PASS** | Valid SARIF 2.1.0 JSON (`sarif_valid_json: true`) |

*Note*: Subprocess execution is not an OS security sandbox; untrusted code still shares user OS permissions unless wrapped in a container/microVM.
