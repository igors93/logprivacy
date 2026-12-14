"""CustomRegexRule shares the persistent regex worker instead of spawning per call."""

from __future__ import annotations

import io
import logging
import subprocess
import sys
import threading
from collections.abc import Iterator

import pytest

from logprivacy import Cleaner, CleanerPolicy, CustomRegexRule, LogPrivacyFilter
from logprivacy.exceptions import InputLimitExceededError
from logprivacy.internal import regex_timeout
from logprivacy.rules import custom as custom_module


@pytest.fixture
def worker_strategy(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[subprocess.Popen[bytes]]]:
    """Force the worker strategy and record every process it starts."""
    regex_timeout._shutdown_worker()
    monkeypatch.setattr(custom_module, "_signal_timeout_available", lambda: False)
    monkeypatch.setattr(regex_timeout, "_signal_timeout_available", lambda: False)
    real_popen = subprocess.Popen
    processes: list[subprocess.Popen[bytes]] = []

    def counted_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        process = real_popen(*args, **kwargs)  # type: ignore[call-overload]
        processes.append(process)
        return process

    monkeypatch.setattr(regex_timeout.subprocess, "Popen", counted_popen)
    try:
        yield processes
    finally:
        regex_timeout._shutdown_worker()


def _cleaner(**rule_options: object) -> Cleaner:
    rule = CustomRegexRule(
        name="employee_id",
        category="employee_id",
        pattern=r"EMP-\d{6}",
        **rule_options,  # type: ignore[arg-type]
    )
    return Cleaner(policy=CleanerPolicy(rules=(rule,)))


def test_custom_rule_reuses_one_worker_for_many_calls(
    worker_strategy: list[subprocess.Popen[bytes]],
) -> None:
    cleaner = _cleaner()

    for index in range(20):
        assert cleaner.clean_text(f"user EMP-{index:06d} ok") == "user [REDACTED] ok"

    assert len(worker_strategy) == 1


def test_custom_rule_from_worker_thread_reuses_the_same_worker(
    worker_strategy: list[subprocess.Popen[bytes]],
) -> None:
    cleaner = _cleaner()
    results: list[str] = []

    def run() -> None:
        results.extend(cleaner.clean_text("EMP-000001 and EMP-000002") for _ in range(10))

    threads = [threading.Thread(target=run) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results == ["[REDACTED] and [REDACTED]"] * 30
    assert len(worker_strategy) == 1


def test_custom_rule_worker_enforces_match_budget(
    worker_strategy: list[subprocess.Popen[bytes]],
) -> None:
    rule = CustomRegexRule(name="letter", category="secret", pattern="a")

    assert len(rule.find_limited("aaa", 3)) == 3
    with pytest.raises(InputLimitExceededError) as caught:
        rule.find_limited("aaaa", 3)
    assert caught.value.limit == "max_matches"


def test_custom_rule_worker_is_replaced_after_timeout(
    worker_strategy: list[subprocess.Popen[bytes]],
) -> None:
    slow = CustomRegexRule(name="slow", category="secret", pattern=r"(a+)+$", timeout_seconds=0.05)
    with pytest.raises(InputLimitExceededError) as caught:
        slow.find("a" * 30 + "!")
    assert caught.value.limit == "regex_execution_ms"

    assert _cleaner().clean_text("EMP-123456") == "[REDACTED]"
    assert len(worker_strategy) == 2


def test_frozen_application_never_launches_itself(
    worker_strategy: list[subprocess.Popen[bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)

    with pytest.raises(InputLimitExceededError) as caught:
        _cleaner().clean_text("EMP-123456")

    assert caught.value.limit == "regex_worker_unavailable"
    assert worker_strategy == []


def test_frozen_application_logging_fails_closed_with_marker(
    worker_strategy: list[subprocess.Popen[bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    logger = logging.getLogger("tests.logprivacy.frozen_worker")
    logger.handlers.clear()
    logger.filters.clear()
    logger.propagate = False
    stream = io.StringIO()
    logger.addHandler(logging.StreamHandler(stream))
    logger.addFilter(LogPrivacyFilter(cleaner=_cleaner()))
    try:
        logger.warning("employee EMP-123456")
    finally:
        logger.handlers.clear()
        logger.filters.clear()

    output = stream.getvalue()
    assert "EMP-123456" not in output
    assert "regex_worker_unavailable" in output


def test_timeout_opt_out_runs_in_process_without_worker(
    worker_strategy: list[subprocess.Popen[bytes]],
) -> None:
    assert _cleaner(timeout_seconds=None).clean_text("EMP-123456") == "[REDACTED]"
    assert worker_strategy == []
