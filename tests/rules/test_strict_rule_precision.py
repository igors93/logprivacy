"""Strict-policy phone and IP rules avoid common log false positives."""

from __future__ import annotations

import time

import pytest

from logprivacy import CleanerPolicy, clean_text
from logprivacy.rules import IPAddressRule, PhoneRule


@pytest.fixture(scope="module")
def strict() -> CleanerPolicy:
    return CleanerPolicy.strict()


@pytest.mark.parametrize(
    "text",
    [
        "order_id=123456789012",
        "elapsed_ms=1734180000123",
        "trace 20261214093000123",
        "request took 20261214 ns",
        "date 2026-12-14 10:30:00",
        "hotel 12345678",
        "telemetry_count=12345678",
        "count=1234-5678",
    ],
)
def test_identifiers_and_timestamps_are_not_phone_numbers(strict: CleanerPolicy, text: str) -> None:
    assert clean_text(text, policy=strict) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("tel +55 11 98765-4321", "tel [PHONE]"),
        ("call (11) 98765-4321 now", "call [PHONE] now"),
        ("us 555-123-4567", "us [PHONE]"),
        ("us 555.123.4567", "us [PHONE]"),
        ("+1 (555) 123-4567", "[PHONE]"),
        ("+5511987654321", "[PHONE]"),
        ("contato 98765-4321", "contato [PHONE]"),
        ("phone=11987654321", "phone=[PHONE]"),
        ("celular: 11987654321", "celular: [PHONE]"),
        ("userPhone 11987654321", "userPhone [PHONE]"),
        ('phone_number="11987654321"', 'phone_number="[PHONE]"'),
        ("mobileNo=+5511987654321", "mobileNo=[PHONE]"),
    ],
)
def test_formatted_or_keyed_phone_numbers_are_redacted(
    strict: CleanerPolicy, text: str, expected: str
) -> None:
    assert clean_text(text, policy=strict) == expected


@pytest.mark.parametrize(
    "text",
    [
        "version 1.2.3.4 released",
        "v1.2.3.4",
        "ver=1.2.3.4",
        "release: 10.2.0.1",
        "lib 1.2.3.4.5",
        "build 10.0.0.1.20261214",
    ],
)
def test_versions_are_not_ip_addresses(strict: CleanerPolicy, text: str) -> None:
    assert clean_text(text, policy=strict) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ip 192.168.10.25", "ip [IP_ADDRESS]"),
        ("from 10.0.0.1:8080", "from [IP_ADDRESS]:8080"),
        ("client=172.16.0.9,", "client=[IP_ADDRESS],"),
        ("IP 10.0.0.1.", "IP [IP_ADDRESS]."),
        ("dev 10.0.0.1", "dev [IP_ADDRESS]"),
    ],
)
def test_ip_addresses_are_redacted(strict: CleanerPolicy, text: str, expected: str) -> None:
    assert clean_text(text, policy=strict) == expected


def test_rules_keep_their_public_shape() -> None:
    assert PhoneRule().pattern.pattern
    assert IPAddressRule().pattern.pattern
    assert CleanerPolicy.from_dict({"schema_version": 1, "base": "strict"}).to_dict()["base"] == (
        "strict"
    )


@pytest.mark.parametrize(
    "text",
    [
        "+1 " * 200_000,
        "11 " * 200_000,
        "phone " * 100_000,
        "1." * 300_000,
        "Phone=" + "1" * 500_000,
    ],
)
def test_strict_rules_stay_linear_on_hostile_input(strict: CleanerPolicy, text: str) -> None:
    started = time.perf_counter()
    clean_text(text[:999_000], policy=strict)

    assert time.perf_counter() - started < 5.0
