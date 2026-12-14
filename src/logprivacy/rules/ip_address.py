"""IP address redaction rule."""

from __future__ import annotations

import re

from logprivacy.internal.matches import _DetectedMatch
from logprivacy.rules.base import RegexRedactionRule

# Four octets that are not part of a longer dotted sequence (``1.2.3.4.5`` is
# a version, not an address) and not glued to identifier characters.
_IPV4_PATTERN = (
    r"(?<![\w.])"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
    r"(?!\.?\d)(?!\w)"
)

# Dotted quads introduced as versions (``version 1.2.3.4``, ``v=1.2.3.4``,
# ``release: 1.2.3.4``) are not addresses.
_VERSION_CONTEXT = re.compile(r"(?i)\b(?:version|ver|release|v)[ \t]*[:=]?[ \t]*\Z")
_VERSION_CONTEXT_WINDOW = 16


class IPAddressRule(RegexRedactionRule):
    """Detect IPv4 addresses."""

    def __init__(self) -> None:
        super().__init__(
            name="ip_address",
            category="ip_address",
            pattern=re.compile(_IPV4_PATTERN),
            reason="text matched an IPv4 address",
        )

    def _find_matches(
        self,
        text: str,
        *,
        max_matches: int | None,
    ) -> tuple[_DetectedMatch, ...]:
        return tuple(
            match
            for match in super()._find_matches(text, max_matches=max_matches)
            if not _VERSION_CONTEXT.search(
                text, max(0, match.start - _VERSION_CONTEXT_WINDOW), match.start
            )
        )
