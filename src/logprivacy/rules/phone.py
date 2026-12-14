"""Phone number redaction rule."""

from __future__ import annotations

import re

from logprivacy.exceptions import InputLimitExceededError
from logprivacy.internal.matches import _DetectedMatch
from logprivacy.rules.base import RegexRedactionRule

# A bare run of digits is far more often an order ID, a millisecond timestamp
# or a counter than a phone number, so the structural pattern requires phone
# formatting: a leading ``+``, an area code in parentheses, or separators
# between digit groups.
_PHONE_PATTERN = (
    r"(?<![\w+])"
    r"(?:"
    r"\+\d{8,15}|"
    r"\+\d{1,3}[-.\s]?(?:\(\d{1,4}\)|\d{1,4})(?:[-.\s]\d{2,5}){1,4}|"
    r"\(\d{2,4}\)[-.\s]?\d{3,5}[-.\s]?\d{4}|"
    r"\d{2,4}[-.\s]\d{3,5}[-.\s]\d{4}|"
    r"\d{5}-\d{4}"
    r")"
    r"(?![\d\w])"
)

# Unformatted digits are accepted only next to a phone-like key, e.g.
# ``phone=11987654321``, ``celular: 11987654321`` or ``userPhone 11987654321``.
# A lowercase keyword must not continue a word (``hotel``, ``telemetry``);
# a capitalized one may follow a camelCase prefix.
_PHONE_KEYWORDS = (
    r"telephone|telefone|tel|cellphone|cellular|celular|cell|mobile|phone|whatsapp|fax|msisdn"
)
_KEYED_PHONE_PATTERN = re.compile(
    r"(?:(?<![A-Za-z])|(?=[A-Z]))"
    rf"(?i:(?:{_PHONE_KEYWORDS})(?:[_-]?(?:number|num|nr|no))?)"
    r"(?![a-z])"
    r"['\"]?[ \t]*[:=]?[ \t]*['\"]?"
    r"(?P<value>\+?\d{8,15})(?!\d)"
)
_PHONE_KEY_HINT = re.compile(r"phone|tel|mobile|cell|celular|whatsapp|fax|msisdn", re.IGNORECASE)
_MIN_PHONE_DIGITS = 8
_MAX_PHONE_DIGITS = 15


class PhoneRule(RegexRedactionRule):
    """Detect formatted phone numbers and unformatted ones next to a phone key."""

    def __init__(self) -> None:
        super().__init__(
            name="phone",
            category="phone",
            pattern=re.compile(_PHONE_PATTERN),
            reason="text matched a phone-like pattern",
        )

    def _find_matches(
        self,
        text: str,
        *,
        max_matches: int | None,
    ) -> tuple[_DetectedMatch, ...]:
        matches: list[_DetectedMatch] = []
        seen: set[tuple[int, int]] = set()

        def add(start: int, end: int, matched: str) -> None:
            if (start, end) in seen:
                return
            digits = sum(char.isdigit() for char in matched)
            if not _MIN_PHONE_DIGITS <= digits <= _MAX_PHONE_DIGITS:
                return
            if max_matches is not None and len(matches) >= max_matches:
                raise InputLimitExceededError(limit="max_matches", maximum=max_matches)
            seen.add((start, end))
            matches.append(
                _DetectedMatch(
                    rule_name=self.name,
                    category=self.category,
                    start=start,
                    end=end,
                    matched=matched,
                    reason=self.reason,
                )
            )

        for match in self.pattern.finditer(text):
            add(match.start(), match.end(), match.group(0))
        if _PHONE_KEY_HINT.search(text):
            for match in _KEYED_PHONE_PATTERN.finditer(text):
                add(match.start("value"), match.end("value"), match.group("value"))
        return tuple(matches)
