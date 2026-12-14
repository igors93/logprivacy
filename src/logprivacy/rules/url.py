"""URL redaction rule."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote_plus

from logprivacy.exceptions import InputLimitExceededError
from logprivacy.field_rules.rules import normalize_field_name
from logprivacy.internal.matches import _DetectedMatch
from logprivacy.internal.sensitive_keys import (
    DEFAULT_SENSITIVE_KEY_INDEX,
    has_sensitive_suffix,
    is_url_only_sensitive_key,
)
from logprivacy.rules.base import RegexRedactionRule
from logprivacy.rules.email import _EMAIL_PATTERN

# Percent-encoded values hide their content from the other text rules, so an
# encoded email (``john%40example.com``) is checked after decoding.
_EMAIL = re.compile(_EMAIL_PATTERN)

_URL_PATTERN = r"https?://[^\s'\"<>]+"
# Sentence punctuation that commonly follows a URL in prose and is not part of it.
_TRAILING_PUNCTUATION = ".,;:!?)]}"

_COMPONENT_REASON = "URL component carries a credential or sensitive parameter"
_FULL_REASON = "text matched an HTTP or HTTPS URL"
_USERINFO_REASON = "URL user information may contain a username and password"
_BUDGET_REASON = "URL parameters beyond the inspection budget are redacted"

# Parameters inspected per scanned text. Beyond it the rest of every query or
# fragment is redacted as a whole, which bounds the cost of hostile URLs while
# failing closed.
_MAX_PARAMETERS_PER_TEXT = 10_000
_MAX_CACHED_KEY_CHARS = 64


@dataclass(slots=True)
class _ParameterBudget:
    remaining: int = _MAX_PARAMETERS_PER_TEXT


class UrlRule(RegexRedactionRule):
    """Redact the sensitive parts of HTTP and HTTPS URLs found in text.

    By default the scheme, host, path and ordinary parameters stay readable for
    debugging, and only these components are redacted:

    - user information (``https://user:pass@host``);
    - values of sensitive query or fragment parameters: the default sensitive
      keys (``token``, ``password``, ``api_key``, ...) and URL secrets such as
      ``code``, ``key``, ``sig`` and ``X-Amz-Signature``.

    Everything else in the URL is still scanned by the other rules, so an email
    or a provider token in the path is redacted by its own rule. This mirrors
    ``clean_url()``.

    ``UrlRule(redact_full=True)`` restores whole-URL redaction (``[URL]``) for
    applications whose URL paths are themselves sensitive.
    """

    __slots__ = ("redact_full",)

    redact_full: bool

    def __init__(self, *, redact_full: bool = False) -> None:
        if not isinstance(redact_full, bool):
            raise TypeError("redact_full must be a boolean")
        super().__init__(
            name="url",
            category="url",
            pattern=re.compile(_URL_PATTERN, re.IGNORECASE),
            reason=_FULL_REASON if redact_full else _COMPONENT_REASON,
        )
        object.__setattr__(self, "redact_full", redact_full)

    def _find_matches(
        self,
        text: str,
        *,
        max_matches: int | None,
    ) -> tuple[_DetectedMatch, ...]:
        if self.redact_full:
            return super()._find_matches(text, max_matches=max_matches)

        matches: list[_DetectedMatch] = []
        budget = _ParameterBudget()
        for url_match in self.pattern.finditer(text):
            url = url_match.group(0).rstrip(_TRAILING_PUNCTUATION)
            offset = url_match.start()
            for start, end, category, reason in _sensitive_url_spans(url, budget):
                if max_matches is not None and len(matches) >= max_matches:
                    raise InputLimitExceededError(limit="max_matches", maximum=max_matches)
                matches.append(
                    _DetectedMatch(
                        rule_name=self.name,
                        category=category,
                        start=offset + start,
                        end=offset + end,
                        matched=url[start:end],
                        reason=reason,
                    )
                )
        return tuple(matches)


def _sensitive_url_spans(
    url: str,
    budget: _ParameterBudget,
) -> Iterator[tuple[int, int, str, str]]:
    """Yield ``(start, end, category, reason)`` for sensitive parts of ``url``."""
    netloc_start = url.find("://") + 3
    netloc_end = len(url)
    for delimiter in "/?#":
        position = url.find(delimiter, netloc_start)
        if position != -1:
            netloc_end = min(netloc_end, position)

    userinfo_end = url.rfind("@", netloc_start, netloc_end)
    if userinfo_end > netloc_start:
        yield netloc_start, userinfo_end, "credential", _USERINFO_REASON

    fragment_start = url.find("#", netloc_end)
    query_start = url.find("?", netloc_end)
    if query_start != -1 and (fragment_start == -1 or query_start < fragment_start):
        query_end = fragment_start if fragment_start != -1 else len(url)
        yield from _sensitive_parameter_spans(url, query_start + 1, query_end, budget)
    if fragment_start != -1:
        yield from _sensitive_parameter_spans(url, fragment_start + 1, len(url), budget)


def _sensitive_parameter_spans(
    url: str,
    start: int,
    end: int,
    budget: _ParameterBudget,
) -> Iterator[tuple[int, int, str, str]]:
    """Yield value spans of sensitive ``key=value`` parameters in ``url[start:end]``."""
    position = start
    while position < end:
        if budget.remaining <= 0:
            yield position, end, "url", _BUDGET_REASON
            return
        budget.remaining -= 1
        separator = url.find("&", position, end)
        parameter_end = end if separator == -1 else separator
        equals = url.find("=", position, parameter_end)
        if equals > position and parameter_end > equals + 1:
            raw_key = url[position:equals]
            key = (
                _classify_cached(raw_key)
                if len(raw_key) <= _MAX_CACHED_KEY_CHARS
                else _classify(raw_key)
            )
            value = url[equals + 1 : parameter_end]
            if key is not None:
                category = "email" if key == "email" else "secret"
                reason = f"URL parameter {key!r} is considered sensitive"
                yield equals + 1, parameter_end, category, reason
            elif "%" in value and _EMAIL.search(unquote_plus(value)):
                yield equals + 1, parameter_end, "email", "URL parameter contains an encoded email"
        position = parameter_end + 1


def _classify(raw_key: str) -> str | None:
    """Return the normalized key when the parameter is sensitive, else ``None``."""
    key = normalize_field_name(unquote_plus(raw_key))
    if has_sensitive_suffix(key, DEFAULT_SENSITIVE_KEY_INDEX) or is_url_only_sensitive_key(key):
        return key
    return None


_classify_cached = lru_cache(maxsize=1024)(_classify)
