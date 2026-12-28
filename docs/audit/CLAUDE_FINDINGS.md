# Consolidated Review Findings (A01–E03)

This register records all findings investigated, reproduced, fixed, and regression-tested during the TraceLens Audit, Test Expansion & Engineering Hardening Programme.

## Summary by Domain

- **Semantic & Proof Correctness (A01–A07, B01)**:
  - Fixed default parameter loss (`A01`), silent discarding of potentially raising statements (`A02`), implicit `None` fall-through conflation (`A03`), generator `yield` conversion (`A04`), custom decorator erasure (`A05`), and unexhausted `bounded_exhaustive=True` string/container claims (`B01`).
  - Verified that mutation filtering (`A07`) never suppresses mutants based on unsound equivalence verdicts.
- **Runtime & Security Hardening (C01–C04)**:
  - Fixed tracer crash/control-flow corruption when `Exception.__str__` raises (`C01`).
  - Fixed quoted dict/JSON key redaction (`C02`) while avoiding false-positive redaction of colon-separated `file:func:var` qualnames.
  - Fixed `RedactionPolicy.secret_patterns` propagation into isolated child tracer processes (`C03`).
  - Implemented atomic periodic flushing, `SIGTERM` flushing, and `Popen` `terminate()` -> `kill()` escalation so timeouts and abrupt kills preserve partial traces with `complete=False` (`C04`).
- **CLI & Stage 1 Integration (D01–D03)**:
  - `verify-refactor` now returns exit code `1` on `SILENT_BUG_DETECTED`, `0` otherwise, and `2` on invalid args/refs (`D01`).
  - `investigate` defaults to `read_only=True` so target repositories are never modified with `.tracelens/` unless `--persist` is passed (`D02`).
  - Verified end-to-end Stage 1 wiring across `intent/`, `correlation/integrity.py`, and `capsule/` (`D03`).
- **Branding, Docs & Hygiene (E01–E03)**:
  - Updated CLI mutation banner to `TraceLens Mutation` while preserving historical `MutaSnap` attribution (`E01`).
  - Replaced machine-specific `/home/parshv-chandaria/...` paths in Markdown docs with portable placeholders without altering hashed provenance JSONs (`E02`).
  - Preserved all 22 MB of `docs/validation/artifacts_v2/` and documented checksums and regeneration commands in `docs/validation/ARTIFACT_RETENTION_POLICY.md` (`E03`).
