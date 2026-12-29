"""Unit tests for pricing.calculate_discount (pass on both v1 and v2!)."""

from pricing import calculate_discount


def test_no_discount_below_threshold() -> None:
    assert calculate_discount(50) == 0


def test_discount_above_threshold() -> None:
    assert calculate_discount(150) == 30
