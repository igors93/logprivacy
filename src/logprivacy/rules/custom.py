"""Custom user-defined redaction rules."""

from __future__ import annotations

import math
import re

from logprivacy.internal.matches import _DetectedMatch
from logprivacy.internal.regex_timeout import (
    _signal_timeout_available,
    regex_finditer_with_timeout,
)
from logprivacy.rules.base import RegexRedactionRule

_DEFAULT_TIMEOUT_SECONDS = 0.25

__all__ = ["CustomRegexRule", "_signal_timeout_available"]


class CustomRegexRule(RegexRedactionRule):
    """Create a custom regex rule with isolated, time-bounded execution."""

    __slots__ = ("timeout_seconds",)

    timeout_seconds: float | None

    def __init__(
        self,
        *,
        name: str,
        category: str,
        pattern: str,
        flags: int = 0,
        reason: str = "text matched a custom redaction rule",
        timeout_seconds: float | None = _DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if timeout_seconds is not None:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise TypeError("timeout_seconds must be a positive number or None")
            if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
                raise ValueError("timeout_seconds must be greater than zero")
            timeout_seconds = float(timeout_seconds)

        super().__init__(
            name=name,
            category=category,
            pattern=re.compile(pattern, flags),
            reason=reason,
        )
        object.__setattr__(self, "timeout_seconds", timeout_seconds)

    def find(self, text: str) -> tuple[_DetectedMatch, ...]:
        """Return matches while enforcing the configured execution timeout."""
        return self._find_matches_with_timeout(text, max_matches=None)

    def find_limited(self, text: str, max_matches: int) -> tuple[_DetectedMatch, ...]:
        """Return a bounded number of matches within the execution timeout."""
        return self._find_matches_with_timeout(text, max_matches=max_matches)

    def _find_matches_with_timeout(
        self,
        text: str,
        *,
        max_matches: int | None,
    ) -> tuple[_DetectedMatch, ...]:
        timeout_seconds = self.timeout_seconds
        if timeout_seconds is None:
            return super()._find_matches(text, max_matches=max_matches)

        # Looked up through this module so tests can force the worker strategy.
        spans = regex_finditer_with_timeout(
            self.pattern,
            text,
            max_matches=max_matches,
            timeout_seconds=timeout_seconds,
            use_signal=_signal_timeout_available(),
        )
        return tuple(
            _DetectedMatch(
                rule_name=self.name,
                category=self.category,
                start=start,
                end=end,
                matched=matched,
                reason=self.reason,
            )
            for start, end, matched in spans
        )
