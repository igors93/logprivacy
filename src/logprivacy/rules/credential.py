"""Credential key/value redaction rule."""

from __future__ import annotations

import re

from logprivacy.exceptions import InputLimitExceededError
from logprivacy.internal.matches import _DetectedMatch
from logprivacy.masking.strategy import MaskingStrategy
from logprivacy.masking.value import mask_concrete_value
from logprivacy.rules.base import RedactionRule

# A key may carry a prefix of identifier components, so ``db_password``,
# ``x-api-key``, ``aws_secret_access_key``, ``userPassword`` and
# ``spring.datasource.password`` are all recognized. The sensitive term must
# start at a component boundary (``_``, ``.``, ``-`` or a camelCase hump) and
# end the key, which keeps ``token_count``, ``max_tokens``, ``password_policy``
# and ``tokenizer`` out. Restricting term attempts to component boundaries keeps
# the scan close to the cost of a plain ``\b`` anchor, and the bounded prefix
# prevents quadratic work on long identifiers.
_KEY_PREFIX = r"(?<![\w.-])(?:[\w.-]{0,64}?(?:[_.-]|(?-i:[a-z0-9](?=[A-Z]))))??"
_SENSITIVE_KEY_TERMS = (
    r"pass(?:word|wd|phrase)|pwd|secret|token|"
    r"(?:api|secret|access|private|signing|encryption|master|client)[_-]?key|"
    r"session[_-]?id|credentials?|authorization|cookie"
)

# One ``name=value`` authorization parameter, as used by Digest, AWS SigV4 and
# similar schemes. Values may be quoted.
_AUTH_PARAM = r"[A-Za-z][\w-]{0,64}=(?:\"[^\"\r\n]{0,4096}\"|[^'\"\s,;&]{0,4096})"

_AUTHORIZATION_PATTERN = re.compile(
    r"(?P<key_quote>['\"]?)"
    rf"(?P<key>{_KEY_PREFIX}authorization)"
    r"(?P=key_quote)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>['\"]?)"
    r"(?P<scheme>[A-Za-z][A-Za-z0-9._~+/-]{0,64})"
    r"(?P<scheme_sep>[ \t]+)"
    rf"(?P<value>{_AUTH_PARAM}(?:[ \t]*,[ \t]*{_AUTH_PARAM}){{0,64}}|[^'\"\s,;&]+)"
    r"(?P=quote)",
    re.IGNORECASE,
)

# Credentials embedded in any URI scheme: ``postgresql://user:pass@host``,
# ``redis://:pass@host``, ``amqp://user:pass@host``. Only the password is
# redacted; the scheme, user and host remain visible for debugging.
# Cheap literal guard: the authorization pattern only runs when the header name
# is present, so ordinary text does not pay for its prefix scan.
_AUTHORIZATION_HINT = re.compile(r"authorization", re.IGNORECASE)

# The match starts at the ``://`` literal so the regex engine can skip text
# without it quickly; the scheme stays in place outside the match.
_URI_CREDENTIAL_PATTERN = re.compile(
    r"(?P<prefix>://[^\s:/?#@'\"<>]{0,256}:)"
    r"(?P<value>[^\s/?#@'\"<>]{1,1024})"
    r"(?=@)"
)

_CREDENTIAL_PATTERN = re.compile(
    r"(?P<key_quote>['\"]?)"
    rf"(?P<key>{_KEY_PREFIX}(?:{_SENSITIVE_KEY_TERMS}))"
    r"(?P=key_quote)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?:"
    r'"(?P<double_value>(?:\\.|[^"\\\r\n])*)"|'
    r"'(?P<single_value>(?:\\.|[^'\\\r\n])*)'|"
    r"(?P<bracketed_value>\[(?:\\.|[^\]\\\r\n])*\])|"
    r"(?P<bare_value>[^'\"\s,;&}\]]+)"
    r")",
    re.IGNORECASE,
)


def _ranges_overlap(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    """Return whether ``[start, end)`` overlaps any protected range."""
    return any(
        start < protected_end and protected_start < end for protected_start, protected_end in ranges
    )


def _credential_value(match: re.Match[str]) -> tuple[str, str]:
    """Return the original quote and value from a credential assignment."""
    double_value = match.group("double_value")
    if double_value is not None:
        return '"', double_value

    single_value = match.group("single_value")
    if single_value is not None:
        return "'", single_value

    bracketed_value = match.group("bracketed_value")
    if bracketed_value is not None:
        return "", bracketed_value

    bare_value = match.group("bare_value")
    assert bare_value is not None
    return "", bare_value


class CredentialRule(RedactionRule):
    """Detect values assigned to credential-like keys."""

    name = "credential"
    category = "credential"

    def find(self, text: str) -> tuple[_DetectedMatch, ...]:
        """Return credential assignments as internal matches."""
        return self._find_matches(text, max_matches=None)

    def find_limited(self, text: str, max_matches: int) -> tuple[_DetectedMatch, ...]:
        """Return credential assignments without exceeding the match budget."""
        return self._find_matches(text, max_matches=max_matches)

    def _find_matches(
        self,
        text: str,
        *,
        max_matches: int | None,
    ) -> tuple[_DetectedMatch, ...]:
        matches: list[_DetectedMatch] = []
        authorization_ranges: list[tuple[int, int]] = []

        authorization_matches = (
            _AUTHORIZATION_PATTERN.finditer(text) if _AUTHORIZATION_HINT.search(text) else ()
        )
        for match in authorization_matches:
            if max_matches is not None and len(matches) >= max_matches:
                raise InputLimitExceededError(limit="max_matches", maximum=max_matches)
            scheme = match.group("scheme")
            category = "token" if scheme.casefold() == "bearer" else "credential"
            matches.append(
                _DetectedMatch(
                    rule_name=self.name,
                    category=category,
                    start=match.start(),
                    end=match.end(),
                    matched=match.group(0),
                    reason=f"authorization scheme {scheme!r} carries a sensitive credential",
                    metadata={
                        "kind": "authorization",
                        "key_quote": match.group("key_quote"),
                        "key": match.group("key"),
                        "sep": match.group("sep"),
                        "quote": match.group("quote"),
                        "scheme": scheme,
                        "scheme_sep": match.group("scheme_sep"),
                        "value": match.group("value"),
                    },
                )
            )
            authorization_ranges.append((match.start(), match.end()))

        for match in _URI_CREDENTIAL_PATTERN.finditer(text):
            if max_matches is not None and len(matches) >= max_matches:
                raise InputLimitExceededError(limit="max_matches", maximum=max_matches)
            matches.append(
                _DetectedMatch(
                    rule_name=self.name,
                    category=self.category,
                    start=match.start(),
                    end=match.end(),
                    matched=match.group(0),
                    reason="URI user information contains a password",
                    metadata={
                        "kind": "uri",
                        "prefix": match.group("prefix"),
                        "value": match.group("value"),
                    },
                )
            )

        for match in _CREDENTIAL_PATTERN.finditer(text):
            if _ranges_overlap(match.start(), match.end(), authorization_ranges):
                continue
            if max_matches is not None and len(matches) >= max_matches:
                raise InputLimitExceededError(limit="max_matches", maximum=max_matches)

            quote, value = _credential_value(match)
            matches.append(
                _DetectedMatch(
                    rule_name=self.name,
                    category=self.category,
                    start=match.start(),
                    end=match.end(),
                    matched=match.group(0),
                    reason=f"key {match.group('key')!r} is considered sensitive",
                    metadata={
                        "key_quote": match.group("key_quote"),
                        "key": match.group("key"),
                        "sep": match.group("sep"),
                        "quote": quote,
                        "value": value,
                    },
                )
            )
        return tuple(matches)

    def replacement_for(self, match: _DetectedMatch, masking: MaskingStrategy) -> str:
        """Keep the credential key visible and redact only the concrete value."""
        key_quote = match.metadata.get("key_quote", "")
        key = match.metadata.get("key", "secret")
        sep = match.metadata.get("sep", "=")
        quote = match.metadata.get("quote", "")
        value = match.metadata.get("value", "")

        replacement = mask_concrete_value(
            value,
            category=match.category,
            rule_name=match.rule_name,
            reason=match.reason,
            masking=masking,
        )

        if match.metadata.get("kind") == "uri":
            return f"{match.metadata.get('prefix', '')}{replacement}"

        key_assignment = f"{key_quote}{key}{key_quote}{sep}"
        if match.metadata.get("kind") == "authorization":
            scheme = match.metadata.get("scheme", "")
            scheme_sep = match.metadata.get("scheme_sep", " ")
            return f"{key_assignment}{quote}{scheme}{scheme_sep}{replacement}{quote}"

        return f"{key_assignment}{quote}{replacement}{quote}"
