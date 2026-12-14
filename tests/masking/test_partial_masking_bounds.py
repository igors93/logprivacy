"""Partial masking reveals a bounded fraction of a value and never its length."""

from __future__ import annotations

import pytest

from logprivacy import CleanerPolicy, PartialMaskingStrategy, clean, clean_text
from logprivacy.masking.masks import PARTIAL_FILL, mask_card, mask_email, mask_middle


def _visible_characters(masked: str) -> int:
    return len(masked.replace(PARTIAL_FILL, ""))


@pytest.mark.parametrize("length", range(1, 200))
def test_mask_middle_never_reveals_more_than_a_quarter(length: int) -> None:
    value = "x" * length

    masked = mask_middle(value)

    assert PARTIAL_FILL in masked
    assert _visible_characters(masked) * 4 <= length


@pytest.mark.parametrize("value", ["a", "hunter2", "abcdefghijk"])
def test_short_values_are_masked_entirely(value: str) -> None:
    assert mask_middle(value) == PARTIAL_FILL


def test_output_length_does_not_follow_the_value_length() -> None:
    assert len(mask_middle("a" * 40)) == len(mask_middle("a" * 400))
    assert clean_text("password=abc", policy=CleanerPolicy.default(masking="partial")) == (
        clean_text("password=abcdefghij", policy=CleanerPolicy.default(masking="partial"))
    )


def test_mask_middle_examples() -> None:
    assert mask_middle("abcdefghijklmnop") == "ab****op"
    assert mask_middle("a" * 12) == "a****a"
    assert mask_middle("0123456789" * 4) == "0123****6789"


def test_tokens_reveal_a_bounded_prefix_and_suffix() -> None:
    policy = CleanerPolicy.default(masking="partial")
    token = "abcdefghijklmnop"

    cleaned = clean_text(f"token={token}", policy=policy)

    assert cleaned == "token=ab****op"


def test_card_numbers_keep_only_the_last_four_digits() -> None:
    policy = CleanerPolicy.default(masking="partial")

    assert clean_text("card 4111 1111 1111 1111", policy=policy) == "card ****1111"
    assert mask_card("4111-1111-1111-1111") == "****1111"
    assert mask_card("1234") == PARTIAL_FILL


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("john@example.com", "j***@example.com"),
        ("ana@example.com", "a***@example.com"),
        ("jo@example.com", "***@example.com"),
        ("@example.com", "***@example.com"),
    ],
)
def test_email_reveals_first_character_only_for_longer_local_parts(
    value: str, expected: str
) -> None:
    assert mask_email(value) == expected


def test_sensitive_mapping_values_use_bounded_partial_masking() -> None:
    policy = CleanerPolicy.default(masking="partial")

    assert clean({"password": "hunter2"}, policy=policy) == {"password": PARTIAL_FILL}


def test_partial_strategy_category_placeholder_is_unchanged() -> None:
    assert PartialMaskingStrategy().mask_category("email") == "[EMAIL]"
