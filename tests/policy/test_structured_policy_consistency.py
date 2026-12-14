"""Field rules, path rules and allowlists apply to every API that takes a policy."""

from __future__ import annotations

import io
import logging
from collections.abc import Iterator

import pytest

from logprivacy import (
    CleanerPolicy,
    FieldRule,
    HMACMaskingStrategy,
    LogBlockedError,
    LogPrivacyAssertionError,
    PathRule,
    assert_clean,
    audit,
    clean,
    get_safe_logger,
    safe_print,
    to_safe_data,
)

SSN = "123-45-6789"


@pytest.fixture
def ssn_policy() -> CleanerPolicy:
    return CleanerPolicy.default().add_field_rules(FieldRule.exact("ssn"))


@pytest.fixture
def captured_logger() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    name = "tests.logprivacy.structured_consistency"
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s|%(ssn)s"))
    logger.addHandler(handler)
    yield logger, stream
    logger.handlers.clear()
    logger.filters.clear()


def test_field_rule_masks_in_clean_and_to_safe_data(ssn_policy: CleanerPolicy) -> None:
    payload = {"ssn": SSN, "name": "Ana"}

    assert clean(payload, policy=ssn_policy) == {"ssn": "[SECRET]", "name": "Ana"}
    assert to_safe_data(payload, policy=ssn_policy) == {"ssn": "[SECRET]", "name": "Ana"}


def test_field_rule_makes_audit_unsafe_and_assert_clean_fail(ssn_policy: CleanerPolicy) -> None:
    payload = {"customer": {"ssn": SSN}}

    report = audit(payload, policy=ssn_policy)

    assert report.safe is False
    assert report.locations == ("$.customer.ssn",)
    assert report.findings[0].rule_name == "field_rule"
    assert report.findings[0].end > report.findings[0].start
    with pytest.raises(LogPrivacyAssertionError):
        assert_clean(payload, policy=ssn_policy)


def test_field_rule_applies_to_logging_extras_and_arguments(
    ssn_policy: CleanerPolicy,
    captured_logger: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = captured_logger
    get_safe_logger(logger.name, policy=ssn_policy, level=logging.INFO)

    logger.info("payload=%s", {"ssn": SSN}, extra={"ssn": SSN})

    output = stream.getvalue()
    assert SSN not in output
    assert output == "payload={'ssn': '[SECRET]'}|[SECRET]\n"


def test_field_rule_applies_to_safe_print(ssn_policy: CleanerPolicy) -> None:
    stream = io.StringIO()

    safe_print({"ssn": SSN, "items": [{"ssn": SSN}]}, file=stream, policy=ssn_policy)

    assert SSN not in stream.getvalue()


def test_path_rules_and_actions_match_between_clean_and_to_safe_data() -> None:
    policy = CleanerPolicy.default().add_path_rules(
        PathRule.glob("orders.*.card", action="remove"),
        PathRule.exact("note", action="truncate", max_chars=5),
    )
    payload = {
        "orders": [{"card": "4111", "id": 1}, {"card": "5500", "id": 2}],
        "note": "long free text",
    }
    expected = {
        "orders": [{"card": "[REMOVED]", "id": 1}, {"card": "[REMOVED]", "id": 2}],
        "note": "long [TRUNCATED]",
    }

    assert clean(payload, policy=policy) == expected
    assert to_safe_data(payload, policy=policy) == expected


def test_path_rule_on_sequence_index_applies_in_clean() -> None:
    policy = CleanerPolicy.default().add_path_rules(PathRule.exact("tags.1", action="mask"))

    assert clean({"tags": ("a", "b", "c")}, policy=policy) == {"tags": ("a", "[SECRET]", "c")}


def test_block_rule_raises_in_clean_and_is_reported_by_audit() -> None:
    policy = CleanerPolicy.default().add_field_rules(FieldRule.exact("raw_card", action="block"))
    payload = {"raw_card": "4111"}

    with pytest.raises(LogBlockedError):
        clean(payload, policy=policy)
    report = audit(payload, policy=policy)
    assert report.safe is False
    assert report.locations == ("$.raw_card",)


def test_pseudonymize_rule_applies_in_clean() -> None:
    pseudonymizer = HMACMaskingStrategy(key=b"k" * 32)
    policy = (
        CleanerPolicy.default()
        .add_field_rules(FieldRule.exact("user_id", action="pseudonymize", category="user"))
        .with_pseudonymizer(pseudonymizer)
    )

    cleaned = clean({"user_id": "u-42"}, policy=policy)

    assert cleaned == {"user_id": pseudonymizer.mask_value("u-42", "user")}
    assert cleaned == to_safe_data({"user_id": "u-42"}, policy=policy)


def test_allowlist_omits_fields_in_clean_like_to_safe_data() -> None:
    policy = CleanerPolicy.default().allow_paths("id", "nested.ok", "rows.*.id")
    payload = {
        "id": 1,
        "name": "Ana",
        "nested": {"ok": 1, "hidden": 2},
        "rows": [{"id": 7, "email": "a@example.com"}],
    }
    expected = {"id": 1, "nested": {"ok": 1}, "rows": [{"id": 7}]}

    assert clean(payload, policy=policy) == expected
    assert to_safe_data(payload, policy=policy) == expected


def test_audit_ignores_fields_the_allowlist_omits() -> None:
    policy = CleanerPolicy.default().allow_paths("id")

    assert audit({"id": 1, "debug": "password=hunter2"}, policy=policy).safe is True
    assert audit({"id": "password=hunter2"}, policy=policy).safe is False


def test_allowlist_replaces_logging_extras_and_keeps_named_arguments_resolvable(
    captured_logger: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = captured_logger
    get_safe_logger(
        logger.name,
        policy=CleanerPolicy.default().allow_paths("user"),
        level=logging.INFO,
    )

    logger.info("user=%(user)s ip=%(ip)s", {"user": "ana", "ip": "10.0.0.1"}, extra={"ssn": SSN})

    assert stream.getvalue() == "user=ana ip=[REMOVED]|[REMOVED]\n"


def test_policies_without_structured_controls_keep_their_behavior() -> None:
    payload = {"password": "x", "items": [{"token": "y"}, "ok"], "n": 1}

    assert clean(payload) == {
        "password": "[SECRET]",
        "items": [{"token": "[SECRET]"}, "ok"],
        "n": 1,
    }
    assert audit(payload).locations == ("$.password", "$.items[0].token")
