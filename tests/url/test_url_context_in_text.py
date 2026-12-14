"""URLs inside text keep their context while sensitive components are redacted."""

from __future__ import annotations

import time

import pytest

from logprivacy import (
    CleanerPolicy,
    LogBlockedError,
    PolicyConfigurationError,
    audit,
    clean_text,
    clean_url,
)
from logprivacy.rules import UrlRule


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://api.example.com/v1/users?page=2&token=abc",
            "https://api.example.com/v1/users?page=2&token=[SECRET]",
        ),
        ("Visit https://example.com/docs for help.", "Visit https://example.com/docs for help."),
        (
            "cb https://app.example.com/cb?code=AUTHCODE123&state=xyz#id_token=eyJabc",
            "cb https://app.example.com/cb?code=[SECRET]&state=xyz#id_token=[SECRET]",
        ),
        (
            "https://b.s3.amazonaws.com/f?X-Amz-Credential=AKIA&X-Amz-Signature=beef&X-Amz-Expires=1",
            "https://b.s3.amazonaws.com/f?X-Amz-Credential=[SECRET]&X-Amz-Signature=[SECRET]"
            "&X-Amz-Expires=1",
        ),
        ("https://user:pass@host.example.com/x", "https://user:[SECRET]@host.example.com/x"),
        (
            "https://api.example.com/u/john@example.com/profile",
            "https://api.example.com/u/[EMAIL]/profile",
        ),
        ("https://x.com/?email=john%40example.com", "https://x.com/?email=[EMAIL]"),
        ("see (https://x.com/a?key=SECRETKEY).", "see (https://x.com/a?key=[SECRET])."),
        ("https://x.com/?cache_key=1&sort_key=2", "https://x.com/?cache_key=1&sort_key=2"),
    ],
)
def test_urls_keep_context_and_redact_sensitive_components(text: str, expected: str) -> None:
    assert clean_text(text) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/cb?code=AUTHCODE123&state=xyz",
        "https://b.s3.amazonaws.com/f?X-Amz-Signature=beef&X-Amz-Expires=1",
        "https://api.example.com/v1/users?page=2&token=abc",
        "https://x.com/?sig=abc&page=1",
    ],
)
def test_clean_and_clean_url_agree_on_sensitive_parameters(url: str) -> None:
    assert clean_text(url) == clean_url(url)


def test_plain_urls_are_not_findings_but_url_secrets_are_high_risk() -> None:
    assert audit("Visit https://example.com/docs").safe is True

    report = audit("https://x.com/cb?code=abc")
    assert report.safe is False
    assert report.risk_level == "high"


def test_full_mode_restores_whole_url_redaction() -> None:
    policy = CleanerPolicy.default().with_rules(UrlRule(redact_full=True))

    assert clean_text("go https://x.com/a/b?page=1 now", policy=policy) == "go [URL] now"
    with pytest.raises(PolicyConfigurationError):
        policy.to_dict()


def test_full_mode_requires_a_boolean() -> None:
    with pytest.raises(TypeError):
        UrlRule(redact_full="yes")  # type: ignore[arg-type]


def test_production_policy_blocks_secrets_inside_urls() -> None:
    with pytest.raises(LogBlockedError):
        clean_text("https://x.com/?token=abc", policy=CleanerPolicy.production())


@pytest.mark.parametrize(
    "text",
    [
        "https://x.com/?" + "a=b&" * 200_000,
        "http://" + "@" * 900_000,
        "https://" * 100_000,
        "https://x.com/?" + "%" * 900_000,
        "https://x.com/?email=" + "%40" * 300_000,
    ],
)
def test_url_rule_stays_linear_on_hostile_input(text: str) -> None:
    started = time.perf_counter()
    clean_text(text[:999_000])

    assert time.perf_counter() - started < 5.0


def test_parameters_beyond_the_inspection_budget_fail_closed() -> None:
    many = "&".join(f"k{index}=v" for index in range(10_050))
    text = f"https://x.com/?{many}&token=leak-me"

    cleaned = clean_text(text)

    assert "leak-me" not in cleaned
    assert cleaned.endswith("[URL]")
    assert cleaned.startswith("https://x.com/?k0=v&k1=v")


def test_unique_hostile_parameter_names_stay_fast() -> None:
    text = "https://x.com/?" + "&".join(f"key{index}=v" for index in range(80_000))

    started = time.perf_counter()
    clean_text(text)

    assert time.perf_counter() - started < 5.0
