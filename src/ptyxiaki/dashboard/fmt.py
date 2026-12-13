"""Number formatting as in the thesis text: decimal comma, thin grouping (Phase 4B spec D7a)."""

from __future__ import annotations


def dec(value: float | None, digits: int = 3) -> str:
    """`0.919` -> `0,919`; None -> `–`."""
    if value is None:
        return "–"
    return f"{value:.{digits}f}".replace(".", ",")


def count(value: int | None) -> str:
    """Integers with a dot as the thousands separator, as in Greek: 12345 -> `12.345`."""
    if value is None:
        return "–"
    return f"{value:,d}".replace(",", ".")


def interval(bounds: tuple[float, float] | None, digits: int = 3) -> str:
    """A 95% interval with an en dash, so the decimal commas cannot be misread: `[0,864 – 0,953]`."""
    if bounds is None:
        return "–"
    low, high = bounds
    return f"[{dec(low, digits)} – {dec(high, digits)}]"


def ratio(hits: int, total: int) -> str:
    """`136/148`, the counts behind a rate."""
    return f"{count(hits)}/{count(total)}"
