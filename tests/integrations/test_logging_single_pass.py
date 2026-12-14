"""The logging integration cleans each record once without weakening protection."""

from __future__ import annotations

import io
import logging
from collections.abc import Iterator

import pytest

from logprivacy import Cleaner, CleanerPolicy, LogPrivacyFilter, get_safe_logger
from logprivacy.cleaner import engine
from logprivacy.field_rules import rules
from logprivacy.field_rules.rules import normalize_field_name
from logprivacy.internal.rendering import sanitize_output_text


@pytest.fixture
def app_logger() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s|%(user_email)s"))
    root.handlers[:] = [handler]
    logger = logging.getLogger("tests.logprivacy.single_pass")
    logger.filters.clear()
    yield logger, stream
    logger.filters.clear()
    root.handlers[:] = saved_handlers


def _count_cleaning(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    original = engine.Cleaner.clean_with_result

    def counting(self: engine.Cleaner, text: str):  # type: ignore[no-untyped-def]
        calls.append(text)
        return original(self, text)

    monkeypatch.setattr(engine.Cleaner, "clean_with_result", counting)
    return calls


def test_safe_logger_cleans_each_value_once(
    app_logger: tuple[logging.Logger, io.StringIO],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logger, stream = app_logger
    get_safe_logger(logger.name, level=logging.INFO)
    calls = _count_cleaning(monkeypatch)

    logger.info("user %s token=%s", "john@example.com", "abc", extra={"user_email": "a@b.co"})

    # two arguments, one extra attribute, one rendered message; no second pass
    assert len(calls) == 4
    assert stream.getvalue() == "user [EMAIL] token=[SECRET]|[EMAIL]\n"


def test_values_changed_after_the_first_pass_are_cleaned_again(
    app_logger: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = app_logger
    get_safe_logger(logger.name, level=logging.INFO)

    class AddsContext(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            record.user_email = "john@example.com"
            return True

    # Runs after the LogPrivacy logger filter and before the handler filter.
    logger.addFilter(AddsContext())

    logger.info("login")

    assert stream.getvalue() == "login|[EMAIL]\n"


def test_reassigned_message_is_cleaned_again(
    app_logger: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = app_logger
    get_safe_logger(logger.name, level=logging.INFO)

    class RewritesMessage(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            record.msg = "password=%s"
            record.args = ("hunter2",)
            record.user_email = "-"
            return True

    logger.addFilter(RewritesMessage())

    logger.info("ok")

    assert stream.getvalue() == "password=[SECRET]|-\n"


def test_a_different_cleaner_always_cleans_again() -> None:
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "client %s", ("10.0.0.1",), None)

    LogPrivacyFilter(cleaner=Cleaner()).filter(record)
    assert record.getMessage() == "client 10.0.0.1"

    LogPrivacyFilter(cleaner=Cleaner(policy=CleanerPolicy.strict())).filter(record)
    assert record.getMessage() == "client [IP_ADDRESS]"


def test_tracking_adds_no_attribute_to_the_record() -> None:
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "x=%s", ("y",), None)
    before = set(record.__dict__)

    LogPrivacyFilter().filter(record)

    assert set(record.__dict__) - before <= {"message", "asctime"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain printable text", "plain printable text"),
        ("bell\x07", "bell\\x07"),
        ("esc\x1b[31m", "esc\\x1b[31m"),
        ("zero​width", "zero\\u200bwidth"),
        ("line\nbreak", "line\\x0abreak"),
        ("para sep", "para sep"),
    ],
)
def test_escape_fast_path_matches_the_full_escape(text: str, expected: str) -> None:
    assert sanitize_output_text(text) == expected


def test_normalize_field_name_cache_bypasses_long_names() -> None:
    long_name = "Field" * 40
    before = rules._normalize_field_name_cached.cache_info().currsize

    assert normalize_field_name("userPassword") == "user_password"
    assert normalize_field_name(long_name) == rules._normalize_field_name(long_name)
    assert rules._normalize_field_name_cached.cache_info().currsize <= before + 1
