# C-12 — Large-Function Refactoring Report

**Date:** 2027-01-02  
**Finding label:** C-12 — Large-function refactoring  
**Target:** `compute_predictive_impact` in `src/tracelens/impact/scorer.py`  
**Commits:** `d54d1ce` (characterisation tests), `c300de0` (refactor)

## 1. Finding and scope

The original independent-audit C-12 text was not present in the repository
(`/tmp/TraceLens-Independent-Audit` was absent and no C-12 source reference was
found by search). The target was chosen as the largest monolithic function in
the codebase: `compute_predictive_impact` was 667 lines before the change. Its
public interface and all callers were preserved.

## 2. Characterisation before restructuring

Added `tests/unit/test_c12_scorer_characterization.py` before editing the
implementation. It covers:

- Full report stability on a deterministic fixture repository with all six
  evidence signals, pinned to the normalized JSON SHA-256 digest
  `f24beff1048e303b045b1ed2228d0f935574f31744af4993ff4d5b14c6f8b5d8`.
- Empty repository and non-Git repository behavior.
- Precomputed-input bypass paths (`source_change`, `project_graph`, `tree_diff`,
  `impact`).
- Caught Git-scoping failures and the preserved fallback behavior.
- Ten invalid-input cases and missing-directory error propagation.
- Caller interaction through the existing monkeypatch points
  (`scorer_module.changed_renames`, `discover_project`, `build_project_graph`,
  `diff_source_trees`).

The characterisation tests passed before the refactor and the same digest and
assertions passed after it.

## 3. Responsibilities and control flow preserved

The function takes a repository root, base/head revisions, source root, and
optional precomputed source/graph/diff/impact records plus runtime, mutation,
semantic, intent, and history inputs. It validates inputs, prepares source and
graph artifacts, collects six signal categories, scores affected files and
symbols, and builds the `PredictiveImpactReport` including recommended actions,
limitations, exceptions, and provenance.

Preserved behavior:

- Input validation and error types/messages.
- Ordering of file and symbol scores.
- Fallback paths when Git scoping fails.
- Deterministic report serialization and normalized digest.
- All side effects and existing monkeypatch points.

## 4. Extracted components

The refactor keeps helpers inside `src/tracelens/impact/scorer.py` so existing
imports and patch points remain valid:

- Signal records: `_AstSignal`, `_MutationSignal`, `_SemanticSignal`,
  `_RuntimeSignal`, `_ChurnSignal`.
- Shared state: `_ScoringContext`.
- Input/artifact preparation: `_validate_impact_inputs`,
  `_prepare_source_artifacts`, `_prepare_graph_and_impact`.
- Signal collection: `_collect_ast_signal`, `_collect_mutation_signal`,
  `_collect_semantic_signal`, `_collect_runtime_signal`,
  `_collect_churn_signal`.
- Factor helpers: `_file_*_factor`, `_symbol_*_factor`.
- Score builders: `_score_symbol`, `_build_symbol_scores`,
  `_score_file_entry`, `_build_file_scores`,
  `_build_recommended_actions`.
- Public entry point: `compute_predictive_impact` reduced to an 87-line
  orchestration function; the largest extracted helper is 69 lines.

No unrelated bug fixes, feature changes, or public-interface changes were
included.

## 5. Verification

Focused verification after refactoring:

- `tests/unit/test_c12_scorer_characterization.py`
- `tests/unit/test_c1_impact.py`
- `tests/security/test_core_engines_hardening.py`
- `tests/unit/test_independent_audit_remediation.py`
- `tests/unit/test_stage4_input_explorer.py`
- `tests/unit/test_r1_shared_helpers.py`
- Ruff on the changed file

Result at C-12 time: **68 passed** and Ruff passed. The one full regression
checkpoint after both C-12 and S-02 later passed with **559 passed**.

## 6. Residual limitations

- The refactor improves maintainability and local readability; it does not
  change predictive-impact accuracy or runtime.
- Helpers remain in one module by design to preserve existing monkeypatch
  locations and avoid an interface churn beyond C-12.
