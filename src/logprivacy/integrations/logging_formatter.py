"""Python logging formatter that redacts the final formatted message."""

from __future__ import annotations

import copy
import logging
from collections.abc import Mapping
from typing import Any, Literal

from logprivacy.cleaner import Cleaner
from logprivacy.integrations.logging_filter import LogPrivacyFilter
from logprivacy.internal.rendering import DEFAULT_MAX_RENDER_CHARS, sanitize_output_text

_FormatStyle = Literal["%", "{", "$"]
_FORMAT_FAILURE_TEMPLATE = "[LOGPRIVACY FORMAT ERROR type={type_name}]"


class LogPrivacyFormatter(logging.Formatter):
    """Formatter that sanitizes a copy of each record before formatting it.

    The constructor accepts the same arguments as :class:`logging.Formatter`
    (``fmt``, ``datefmt``, ``style``, ``validate`` and ``defaults``), so it can
    be used directly or through :func:`logging.config.dictConfig`. The cleaner
    is keyword-only::

        LogPrivacyFormatter("%(levelname)s %(message)s", cleaner=Cleaner(policy=policy))

    ``format()`` never raises. The standard library reacts to a formatter
    exception by printing the *original* record message and arguments to
    ``stderr`` from ``Handler.handleError()``, which would disclose the very
    values this formatter exists to protect. Blocked records are therefore
    rendered as a non-sensitive marker, and any other failure is rendered as a
    bounded marker that only names the exception type.
    """

    cleaner: Cleaner

    def __init__(
        self,
        fmt: str | None = None,
        datefmt: str | None = None,
        style: _FormatStyle = "%",
        validate: bool = True,
        *,
        defaults: Mapping[str, Any] | None = None,
        cleaner: Cleaner | None = None,
    ) -> None:
        if isinstance(fmt, Cleaner):
            # Backward compatibility: earlier releases accepted the cleaner as
            # the first positional argument.
            if cleaner is not None:
                raise TypeError("cleaner was given both positionally and by keyword")
            cleaner, fmt = fmt, None
        if fmt is not None and not isinstance(fmt, str):
            raise TypeError("fmt must be a string or None")
        if cleaner is None:
            cleaner = Cleaner()
        if not isinstance(cleaner, Cleaner):
            raise TypeError("cleaner must be a logprivacy.Cleaner instance")

        super().__init__(fmt, datefmt, style, validate, defaults=defaults)
        self.cleaner = cleaner

    def format(self, record: logging.LogRecord) -> str:
        """Format a sanitized copy while preserving multiline diagnostic fields."""
        safe_record = copy.copy(record)
        try:
            # ``drop_blocked=None`` replaces blocked records with a safe marker
            # instead of raising inside the handler.
            LogPrivacyFilter(cleaner=self.cleaner, drop_blocked=None).filter(safe_record)
            return super().format(safe_record)
        except Exception as exc:
            return sanitize_output_text(
                _FORMAT_FAILURE_TEMPLATE.format(type_name=type(exc).__name__),
                max_chars=DEFAULT_MAX_RENDER_CHARS,
            )
