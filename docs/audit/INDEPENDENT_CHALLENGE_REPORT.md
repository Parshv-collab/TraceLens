# Independent Adversarial Challenge Report

## Challenge Scope

Independent adversarial probes were executed against the hardened implementation across M1–M4:

1. **Semantic Soundness (A01–A05, B01)**:
   - Default parameter change (`fee=1` -> `fee=50`): both `compare_functions_cfg` and `compare_functions` returned `DIFFERENT`.
   - Removed potentially raising statement (`y = 1 // x`): both returned `DIFFERENT`.
   - Generator conversion (`yield` after `return`) & custom decorator (`@double`): both returned `UNSUPPORTED`/`UNKNOWN` (never `EQUIVALENT`).
   - Finite-domain string enumeration (`len(s.strip()) >= 0` vs `True` with `bounded_exhaustive=True`): `str_max_len=32` -> `UNKNOWN`; `str_max_len=0` -> `EQUIVALENT`.
2. **Security & Redaction (C01–C04)**:
   - Verified `{'password': 'hunter2secret'}` is scrubbed to `{[REDACTED]}` while `pkg/auth.py:password_option:token` is preserved uncorrupted.
   - Verified hostile `Exception.__str__` raising, custom `secret_patterns` in child processes, timeout partial-trace persistence, and `SIGKILL` periodic flush persistence.
3. **CLI & Hygiene (D01–D03, E01–E02)**:
   - Verified `verify-refactor` returns `1` on `SILENT_BUG_DETECTED`, `0` on `EQUIVALENT_REFACTOR`, and `2` on invalid ref.
   - Verified `investigate` leaves target repo clean (`.tracelens/` absent unless `--persist` is passed).
   - Verified `compileall` across `src/` and `tests/` (`0` syntax errors).
