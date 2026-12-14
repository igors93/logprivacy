"""Coverage of common credential spellings, provider tokens, and URI secrets."""

from __future__ import annotations

import time

import pytest

from logprivacy import CleanerPolicy, clean, clean_text, to_safe_data


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("db_password=hunter2", "db_password=[SECRET]"),
        ("secret_key=abc123xyz", "secret_key=[SECRET]"),
        ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG", "aws_secret_access_key=[SECRET]"),
        ("x-api-key: 9f8e7d6c5b4a", "x-api-key: [SECRET]"),
        ("api-key=9f8e7d6c5b4a", "api-key=[SECRET]"),
        ("user_token=abcdef123456", "user_token=[SECRET]"),
        ("session_id=abcdef123456", "session_id=[SECRET]"),
        ("passphrase=correct", "passphrase=[SECRET]"),
        ("userPassword=hunter2", "userPassword=[SECRET]"),
        ("spring.datasource.password=s3cr3t", "spring.datasource.password=[SECRET]"),
        ("--password=s3cr3t", "--password=[SECRET]"),
        ('{"clientSecret": "abc"}', '{"clientSecret": "[SECRET]"}'),
    ],
)
def test_prefixed_and_camel_case_credential_keys_are_redacted(source: str, expected: str) -> None:
    assert clean_text(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "token_count=5",
        "max_tokens=100",
        "password_policy=strong",
        "cache_key=user:1",
        "tokenizer=bpe",
        "cookie_consent=yes",
    ],
)
def test_keys_that_only_contain_a_sensitive_word_are_not_redacted(source: str) -> None:
    assert clean_text(source) == source


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("Authorization: Token abcdef1234567890", "Authorization: Token [SECRET]"),
        ("Authorization: ApiKey abcdef1234567890", "Authorization: ApiKey [SECRET]"),
        (
            'Authorization: Digest username="bob", realm="x", response="6629fae4"',
            "Authorization: Digest [SECRET]",
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/"
            "aws4_request, SignedHeaders=host, Signature=5d672d79c15b1316",
            "Authorization: AWS4-HMAC-SHA256 [SECRET]",
        ),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: Basic [SECRET]"),
        (
            "Authorization: Bearer abcdefgh12345678 status=401",
            "Authorization: Bearer [TOKEN] status=401",
        ),
    ],
)
def test_authorization_values_are_redacted_for_any_scheme(source: str, expected: str) -> None:
    assert clean_text(source) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "postgresql://admin:S3cretP4ss@db.internal:5432/app",
            "postgresql://admin:[SECRET]@db.internal:5432/app",
        ),
        ("redis://:S3cretP4ss@cache:6379/0", "redis://:[SECRET]@cache:6379/0"),
        ("amqp://guest:guest@rabbit/", "amqp://guest:[SECRET]@rabbit/"),
        ("dsn mongodb+srv://u:p4ss@cluster/db ok", "dsn mongodb+srv://u:[SECRET]@cluster/db ok"),
    ],
)
def test_uri_passwords_are_redacted_for_any_scheme(source: str, expected: str) -> None:
    assert clean_text(source) == expected


def test_uri_without_password_is_unchanged() -> None:
    source = "postgresql://db.internal:5432/app"
    assert clean_text(source) == source


@pytest.mark.parametrize(
    "token",
    [
        "AIzaSyD-1234567890abcdefghijklmnopqrstu",
        "glpat-xxxxxxxxxxxxxxxxxxxx",
        "npm_" + "a" * 36,
        "hf_" + "B" * 34,
        "rk_live_" + "c" * 24,
        "xapp-1-A0123456789-abcdef",
        "pypi-AgEIcHlwaS5vcmc" + "d" * 50,
        "SG." + "e" * 22 + "." + "f" * 43,
    ],
)
def test_provider_tokens_are_redacted(token: str) -> None:
    cleaned = clean_text(f"value {token} end")

    assert cleaned == "value [SECRET] end"


def test_token_ending_with_dash_is_redacted_completely() -> None:
    token = "glpat-" + "x" * 19 + "-"

    assert clean_text(f"t={token}") == "t=[SECRET]"
    assert clean_text(f"{token} next") == "[SECRET] next"


@pytest.mark.parametrize(
    "label",
    ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"],
)
def test_pem_private_key_blocks_are_redacted(label: str) -> None:
    pem = f"-----BEGIN {label}-----\nMIIEowIBAAKCAQEA\nabc+/=\n-----END {label}-----"

    assert clean_text(f"loaded key:\n{pem}\ndone") == "loaded key:\n[SECRET]\ndone"


def test_encrypted_pem_headers_are_redacted() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"
        "MIIEowIBAAKCAQEA\n"
        "-----END RSA PRIVATE KEY-----"
    )

    assert clean_text(pem) == "[SECRET]"


def test_public_key_blocks_are_not_redacted() -> None:
    pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG\n-----END PUBLIC KEY-----"

    assert clean_text(pem) == pem


@pytest.mark.parametrize(
    "key",
    [
        "db_password",
        "userPassword",
        "DB-PASSWORD",
        "x-api-key",
        "X-Api-Key",
        "secret_key",
        "aws_secret_access_key",
        "session_id",
        "refreshToken",
        "proxy-authorization",
    ],
)
def test_structured_keys_ending_with_sensitive_components_are_masked(key: str) -> None:
    payload = {key: "value-that-must-not-leak"}

    assert clean(payload) == {key: "[SECRET]"}
    assert to_safe_data(payload) == {key: "[SECRET]"}


@pytest.mark.parametrize(
    "key",
    ["token_count", "max_tokens", "password_policy", "cookie_consent", "tokenizer", "username"],
)
def test_structured_keys_with_sensitive_words_elsewhere_are_kept(key: str) -> None:
    payload = {key: "visible"}

    assert clean(payload) == payload


def test_custom_sensitive_keys_also_match_as_suffix_components() -> None:
    policy = CleanerPolicy(sensitive_keys=("ssn",))

    assert clean({"customer_ssn": "123", "ssn": "456", "lesson": "x"}, policy=policy) == {
        "customer_ssn": "[SECRET]",
        "ssn": "[SECRET]",
        "lesson": "x",
    }


@pytest.mark.parametrize(
    "text",
    [
        "a" * 400_000 + "=x",
        "a." * 200_000,
        "x://u:" + "a" * 400_000,
        "x://u:p " * 50_000,
        "-----BEGIN PRIVATE KEY-----" * 15_000,
        "Authorization: Digest " + "a=b, " * 50_000,
        "AIza" * 100_000,
        "userPassword" * 30_000,
    ],
)
def test_detection_patterns_stay_linear_on_hostile_input(text: str) -> None:
    started = time.perf_counter()
    clean_text(text)

    assert time.perf_counter() - started < 5.0
