# S-02 — Cross-Format Evidence Parity Report

**Date:** 2027-01-02  
**Finding label:** S-02 — Report evidence-section parity  
**Implementation commit:** `e6db79f`  
**Related test robustness commit:** `ba5a552`

## 1. Canonical evidence contract

The canonical source is the `InvestigationResult` / `CorrelatedReport` data
model. Added `src/tracelens/reporting/evidence_contract.py` to reshape and
redact that data once for HTML, PDF and SARIF without inventing fields.

Covered concepts:

1. Finding identity and classification: `finding_id`, `evidence_kind`,
   `evidence_id`, `related_evidence_ids`, `title`, `summary`, file/line.
2. Severity and confidence: confidence and epistemic status always; severity
   only when present in finding details (otherwise explicitly absent).
3. Semantic verdict: status, reason, solver backend, tier, input origin,
   contract violation, full redacted semantic record.
4. Developer intent: all intent assessments, including `INTENDED_CHANGE`,
   `DIFFERENT_INTENT_UNKNOWN`, `INCONCLUSIVE`, `POTENTIAL_UNINTENDED_REGRESSION`
   and `REQUIREMENT_CONFLICT`.
5. Exact reproduction inputs: semantic replay inputs, verified witness,
   reproducer verified witness, historical reproducer inputs.
6. Before/after observations: semantic replay values/exceptions, historical
   pre/post observations, caller expected/observed outcomes.
7. Execution path and provenance: evidence graph nodes/edges and related
   locations; SARIF also carries evidence graph provenance.
8. Contract or expectation violated: semantic `contract_violated`, intent
   checks/conflicts, historical contract violation.
9. Evidence limitations: report/investigation/propagation limitations,
   per-finding uncertainty reasons, historical limitations.
10. Unsupported, unknown and not-evaluated statuses: explicit status values;
    reproducer `verification_status` is `evaluated` only when execution
    actually ran, otherwise `not_evaluated`; missing semantic/mutation sections
    stay absent instead of becoming false assertions.
11. Proposed fix and verification status: reproducer patch suggestions,
    reproducer execution flags, synthesized test code and kill/pass verification
    flags.
12. Historical evidence: all historical fields including inputs, script,
    pre/post observations, unaffected observations, additional changes,
    missing objects, history completeness and limitations.

## 2. Format changes

- **JSON:** remains the canonical `InvestigationResult.to_dict()` data model.
  All fields above are present and redacted; no parallel schema was invented.
- **HTML:** findings render semantic status/reason/backend/contract violation,
  mutation status, reproduction inputs, before/after observations and replay
  flags. Each finding includes a technical evidence JSON block. Intent, Stage 3
  root-cause/caller evidence, reproducers/proposed fixes, Stage 5 historical
  evidence and synthesized verification tests have main sections plus
  expandable technical appendices. Missing evidence stays absent.
- **PDF:** readable main report plus technical appendices for findings, intent,
  reproducers/proposed fixes, Stage 5 historical observations and synthesized
  tests. Semantic/reproduction/observation fields are shown in the main finding
  sections. All pre/post historical observations and canonical evidence records
  appear in the appendices.
- **SARIF v2.1.0:** standard result/location/related-location fields are kept.
  Result properties carry semantic status/reason/backend, witness, reproducer
  inputs, before/after observations, replay state, details and mutation record.
  Invocation properties carry all intent assessments, all synthesized tests,
  full reproducer/patch records, extended historical records, root-cause groups
  and the evidence graph. Existing `analysisTier`, `inputOrigin` and
  `contractViolated` keys are preserved. No unsupported information is
  represented as a SARIF result assertion.

## 3. Cross-format parity tests

Added `tests/unit/test_s02_evidence_parity.py` with eight representative cases
in one fixture:

1. Confirmed regression (`SEM-CONF-01`).
2. Likely regression (`SEM-LIKELY-02`).
3. Intentional change (`SEM-INTENDED-03`).
4. Unexplained behavioural change (`RUN-UNEXPLAINED-04`).
5. Unsupported analysis (`SEM-UNSUPPORTED-05`).
6. Unknown verdict (`SEM-UNKNOWN-06`).
7. Historical evidence (`HIST-07` plus validated and unsupported historical
   records).
8. Missing or incomplete evidence (`SEM-MISSING-08`).

The test verifies:

- JSON contains all eight cases and true statuses, with missing fields as null.
- HTML is valid markup, contains the canonical JSON record for every finding,
  all intent classifications, reproducer/patch details, historical appendix,
  synthesized tests and limitations.
- PDF starts with `%PDF-`, is parseable, and text extraction finds all key
  semantic, intent, historical, reproducer, verification and missing-evidence
  values plus all technical appendix headings.
- SARIF has valid version/schema/run structure, round-trips as JSON, exposes the
  same finding properties as the canonical view, preserves related locations,
  all intent assessments, historical fields, reproducer statuses, synthesized
  tests, root-cause groups and graph provenance.
- Unsupported and missing cases do not gain invented witnesses, replay records,
  or semantic keys.
- Classification and status are consistent across all formats.

## 4. Verification

Focused verification after S-02:

- `tests/unit/test_s02_evidence_parity.py`
- `tests/unit/test_stage4_repro_verifier.py`
- `tests/unit/test_stage5d_reporting_integration.py`
- `tests/unit/test_z3_and_pdf.py`
- `tests/unit/test_freebuff_d01_d12_remediation.py`
- `tests/integration/test_stage3_reporting_and_cli.py`
- `tests/security/test_stage2_adversarial_semantics.py`

Result at S-02 time: **32 passed** and Ruff passed.

One full-suite run later found one probabilistic failure in
`tests/security/test_stage2_adversarial_semantics.py`: its PDF stream regex
sometimes treated a compressed stream's trailing `\r` byte as a line break and
truncated the zlib payload. Fixed in `ba5a552` with `zlib.decompressobj` and a
non-consuming `endstream` match; the test passed 8 repeated runs. The final
full regression checkpoint passed: **559 passed in 362.07s**.

## 5. Residual limitations

- JSON remains the raw canonical model; it does not duplicate a second
  "canonical evidence" envelope.
- PDF technical appendices grow with the number and size of findings.
- SARIF places extended evidence in `properties`; consumers that ignore SARIF
  property bags will not see the extensions.
- Severity is shown only when present in source finding details; the model does
  not define a universal per-finding severity field.
- S-02 improves evidence consistency, not detection accuracy or runtime.
