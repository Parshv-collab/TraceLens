"""Discount calculation module (v2 - accidental boundary regression)."""


def calculate_discount(price: int) -> int:
    """Return the discount amount for a given item price.

    Bug: ``>=`` was accidentally changed to ``>`` during a refactor,
    breaking the boundary case ``price == 100``.
    """
    if price > 100:
        return price // 5
    return 0
