"""Regression tests for ``LogPrivacyFormatter`` construction and failure safety."""

from __future__ import annotations

import io
import logging
import logging.config
from collections.abc import Iterator

import pytest

from logprivacy import Cleaner, CleanerPolicy, LogPrivacyFormatter

SECRET = "Hunter2SuperSecretValue"


@pytest.fixture
def isolated_logger() -> Iterator[logging.Logger]:
    logger = logging.getLogger("tests.logprivacy.formatter")
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    yield logger
    logger.handlers.clear()
    logger.filters.clear()


def _attach(logger: logging.Logger, formatter: logging.Formatter) -> io.StringIO:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return stream


def test_formatter_accepts_standard_formatter_arguments() -> None:
    formatter = LogPrivacyFormatter("%(levelname)s|%(message)s", datefmt="%Y")
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "token=%s", (SECRET,), None)

    assert formatter.format(record) == "INFO|token=[SECRET]"
    assert isinstance(formatter.cleaner, Cleaner)


def test_formatter_accepts_fmt_keyword_and_brace_style() -> None:
    formatter = LogPrivacyFormatter(fmt="{levelname}:{message}", style="{")
    record = logging.LogRecord("app", logging.WARNING, __file__, 1, "password=%s", (SECRET,), None)

    assert formatter.format(record) == "WARNING:password=[SECRET]"


def test_formatter_keeps_legacy_positional_cleaner() -> None:
    cleaner = Cleaner(policy=CleanerPolicy.strict())
    formatter = LogPrivacyFormatter(cleaner)

    assert formatter.cleaner is cleaner


def test_formatter_rejects_invalid_cleaner() -> None:
    with pytest.raises(TypeError):
        LogPrivacyFormatter(cleaner="not a cleaner")  # type: ignore[arg-type]


def test_formatter_works_with_dict_config(isolated_logger: logging.Logger) -> None:
    stream = io.StringIO()
    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "safe": {
                    "()": "logprivacy.LogPrivacyFormatter",
                    "fmt": "%(levelname)s %(message)s",
                }
            },
            "handlers": {
                "memory": {
                    "class": "logging.StreamHandler",
                    "formatter": "safe",
                    "stream": stream,
                }
            },
            "loggers": {
                isolated_logger.name: {
                    "handlers": ["memory"],
                    "level": "DEBUG",
                    "propagate": False,
                }
            },
        }
    )

    isolated_logger.info("api_key=%s", SECRET)

    assert stream.getvalue() == "INFO api_key=[SECRET]\n"


def test_blocked_record_renders_marker_without_leaking_to_stderr(
    isolated_logger: logging.Logger,
    capsys: pytest.CaptureFixture[str],
) -> None:
    formatter = LogPrivacyFormatter(cleaner=Cleaner(policy=CleanerPolicy.production()))
    stream = _attach(isolated_logger, formatter)

    isolated_logger.warning("login password=%s", SECRET)

    output = stream.getvalue()
    captured = capsys.readouterr()
    assert "LOGPRIVACY BLOCKED" in output
    assert SECRET not in output
    assert SECRET not in captured.err
    assert "Logging error" not in captured.err


def test_format_failure_renders_marker_without_leaking_to_stderr(
    isolated_logger: logging.Logger,
    capsys: pytest.CaptureFixture[str],
) -> None:
    formatter = LogPrivacyFormatter("%(missing_attribute)s %(message)s")
    stream = _attach(isolated_logger, formatter)

    isolated_logger.error("token=%s", SECRET)

    output = stream.getvalue()
    captured = capsys.readouterr()
    assert output.startswith("[LOGPRIVACY FORMAT ERROR type=")
    assert SECRET not in output
    assert SECRET not in captured.err
    assert "Logging error" not in captured.err


def test_formatter_does_not_mutate_original_record() -> None:
    formatter = LogPrivacyFormatter()
    record = logging.LogRecord("app", logging.INFO, __file__, 1, "token=%s", (SECRET,), None)

    formatter.format(record)

    assert record.args == (SECRET,)
