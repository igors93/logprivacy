"""Convenience masking helpers."""

from __future__ import annotations


def keep_edges(value: str, *, left: int = 2, right: int = 2, fill: str = "*") -> str:
    """
    Mask the middle of a value while keeping its edges.

    Example:
        keep_edges("abcdef") -> "ab**ef"
    """
    if len(value) <= left + right:
        return fill * len(value)
    return f"{value[:left]}{fill * (len(value) - left - right)}{value[-right:]}"


PARTIAL_FILL = "****"
_MIN_PARTIAL_LENGTH = 12
_MAX_EDGE = 4
# At most one eighth of the value is revealed on each side, so no more than a
# quarter of any value is ever visible.
_EDGE_DIVISOR = 8


def mask_middle(
    value: str,
    *,
    max_edge: int = _MAX_EDGE,
    min_length: int = _MIN_PARTIAL_LENGTH,
    fill: str = PARTIAL_FILL,
) -> str:
    """Mask a value while revealing at most a quarter of it.

    Up to ``max_edge`` characters are kept on each side, but never more than
    one eighth of the value per side, and nothing for values shorter than
    ``min_length``. The fill has a fixed width, so the output does not reveal
    the length of the original value.

    Example:
        mask_middle("abcdefghijklmnop") -> "ab****op"
        mask_middle("hunter2") -> "****"
    """
    length = len(value)
    edge = min(max_edge, length // _EDGE_DIVISOR)
    if length < min_length or edge <= 0:
        return fill
    return f"{value[:edge]}{fill}{value[-edge:]}"


def mask_email(value: str) -> str:
    """Partially mask an email while keeping the domain visible.

    The first character of the local part is kept only when the local part has
    at least three characters; shorter local parts are masked entirely.
    """
    if "@" not in value:
        return mask_middle(value)
    local, domain = value.split("@", 1)
    if len(local) < 3:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def mask_token(value: str) -> str:
    """Partially mask a token-like value, revealing at most a quarter of it."""
    return mask_middle(value)


def mask_card(value: str) -> str:
    """Mask a payment card number, keeping only its last four digits."""
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) < _MIN_PARTIAL_LENGTH:
        return PARTIAL_FILL
    return f"{PARTIAL_FILL}{digits[-4:]}"
