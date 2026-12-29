"""Discount calculation module (v1 - baseline)."""


def calculate_discount(price: int) -> int:
    """Return the discount amount for a given item price.

    Items priced at 100 or more qualify for a 20% discount;
    items below 100 receive no discount.
    """
    if price >= 100:
        return price // 5
    return 0
