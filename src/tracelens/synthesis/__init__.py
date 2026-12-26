"""Closed-loop test synthesis from verified semantic witnesses."""

from tracelens.synthesis.test_synth import (
    SynthesizedTest,
    render_test_file,
    synthesize_regression_tests_from_verdicts,
    synthesize_targeted_mutants_from_witness,
    synthesize_tests_from_mutations,
)

__all__ = [
    "SynthesizedTest",
    "synthesize_tests_from_mutations",
    "synthesize_regression_tests_from_verdicts",
    "synthesize_targeted_mutants_from_witness",
    "render_test_file",
]
