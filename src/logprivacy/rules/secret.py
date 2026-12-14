"""Common secret redaction rule."""

from __future__ import annotations

import re

from logprivacy.rules.base import RegexRedactionRule

# Prefixed provider tokens. Every token starts with a word character, so one
# ``\b`` anchor bounds the start, and a first-character lookahead rejects most
# positions with a single check. Tokens whose alphabet ends in word characters
# also end at ``\b``; tokens that may end with ``-`` use an explicit lookahead,
# because ``\b`` after a trailing ``-`` would cut the match short.
_TOKEN_CHARS = r"A-Za-z0-9_-"
_PREFIXED_SECRETS = (
    r"\b(?=[sSrgxnhAp])(?:"
    r"(?:"
    r"sk_(?:live|test)_[A-Za-z0-9_-]{8,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{8,}|"
    r"gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"npm_[A-Za-z0-9]{36}|"
    r"hf_[A-Za-z0-9]{30,}|"
    r"A[KS]IA[0-9A-Z]{16}"
    r")\b|"
    r"(?:"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"glpat-[A-Za-z0-9_-]{20,}|"
    r"xapp-[A-Za-z0-9-]{10,}|"
    r"pypi-[A-Za-z0-9_-]{50,}|"
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    rf")(?![{_TOKEN_CHARS}])"
    r")"
)

# PEM private keys (PKCS#1, PKCS#8, EC, OpenSSH, encrypted). The body alphabet
# excludes ``-`` so every BEGIN marker is scanned at most once.
_PRIVATE_KEY_BLOCK = (
    r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----"
    r"(?:\s*(?:Proc-Type|DEK-Info|Comment):[^\r\n]*)*"
    r"[A-Za-z0-9+/=\s]*"
    r"-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----"
)

_SECRET_PATTERN = f"{_PREFIXED_SECRETS}|{_PRIVATE_KEY_BLOCK}"


class SecretRule(RegexRedactionRule):
    """Detect common API-key, provider-token, and private-key formats."""

    def __init__(self) -> None:
        super().__init__(
            name="secret",
            category="secret",
            pattern=re.compile(_SECRET_PATTERN),
            reason="text matched a known secret/token pattern",
        )
