"""Shared sensitive-key vocabulary and matching.

Used by ``CleanerPolicy.is_sensitive_key()``, ``clean_url()`` and ``UrlRule``
so mapping keys, URL parameters and URLs inside free text agree on what is
sensitive.
"""

from __future__ import annotations

from collections.abc import Iterable

from logprivacy.field_rules.rules import normalize_field_name

DEFAULT_SENSITIVE_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "access_token",
    "refresh_token",
    "client_secret",
    "private_key",
    "authorization",
    "cookie",
    "set-cookie",
    "passphrase",
    "secret_key",
    "session_id",
    "sessionid",
)

# URL parameters that carry OAuth codes, signatures and sessions. They are too
# generic to be global mapping keys (``key``, ``code``), so they apply only to
# URL query strings and fragments. Suffix entries also match prefixed names
# such as ``X-Amz-Signature`` or ``X-Amz-Credential``.
_URL_EXACT_SENSITIVE_KEYS = frozenset({"auth", "code", "key", "session"})
_URL_SUFFIX_SENSITIVE_KEYS = frozenset(
    {
        "auth_token",
        "authorization_code",
        "credential",
        "id_token",
        "session_id",
        "sig",
        "signature",
    }
)


def build_sensitive_key_index(keys: Iterable[str]) -> frozenset[str]:
    """Return the normalized form of each non-empty configured key."""
    return frozenset(normalized for normalized in map(normalize_field_name, keys) if normalized)


DEFAULT_SENSITIVE_KEY_INDEX = build_sensitive_key_index(DEFAULT_SENSITIVE_KEYS)


def has_sensitive_suffix(normalized: str, index: frozenset[str]) -> bool:
    """Return whether ``normalized`` equals or ends with an indexed key component."""
    if not normalized:
        return False
    if normalized in index:
        return True
    separator = normalized.find("_")
    while separator != -1:
        if normalized[separator + 1 :] in index:
            return True
        separator = normalized.find("_", separator + 1)
    return False


def is_url_only_sensitive_key(normalized: str) -> bool:
    """Return whether a normalized URL parameter name carries a URL secret."""
    return normalized in _URL_EXACT_SENSITIVE_KEYS or has_sensitive_suffix(
        normalized, _URL_SUFFIX_SENSITIVE_KEYS
    )
