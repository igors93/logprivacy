"""Python logging filter that redacts sensitive data before emission."""

from __future__ import annotations

import logging
import threading
import traceback
import weakref
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import NoReturn

from logprivacy.cleaner import Cleaner
from logprivacy.exceptions import InputLimitExceededError, LogBlockedError
from logprivacy.internal.logging_values import LoggingValueSanitizer
from logprivacy.internal.rendering import (
    DEFAULT_MAX_RENDER_CHARS,
    safe_render,
    sanitize_output_text,
)


def _build_standard_record_attributes() -> frozenset[str]:
    """Return the stdlib attributes that are not user supplied through ``extra``."""
    sample = logging.LogRecord(
        name="logprivacy",
        level=logging.INFO,
        pathname=__file__,
        lineno=0,
        msg="",
        args=(),
        exc_info=None,
    )
    return frozenset((*sample.__dict__, "message", "asctime"))


_STANDARD_RECORD_ATTRIBUTES = _build_standard_record_attributes()
_LIMIT_MESSAGE_FORMAT_CHARS = "message_format_chars"
_FORMAT_FLAGS = frozenset("#0- +")
_FORMAT_LENGTH_MODIFIERS = frozenset("hlL")


def _decimal_exceeds_limit(digits: str, maximum: int) -> bool:
    """Return whether a decimal field exceeds ``maximum`` without large integer parsing."""
    normalized = digits.lstrip("0") or "0"
    maximum_text = str(maximum)
    return len(normalized) > len(maximum_text) or (
        len(normalized) == len(maximum_text) and normalized > maximum_text
    )


def _raise_message_format_limit() -> NoReturn:
    raise InputLimitExceededError(
        limit=_LIMIT_MESSAGE_FORMAT_CHARS,
        maximum=DEFAULT_MAX_RENDER_CHARS,
    )


def _consume_dynamic_size(args: object, index: int) -> tuple[int, int]:
    """Validate one ``*`` width or precision argument and return the next index."""
    if not isinstance(args, tuple) or index >= len(args):
        _raise_message_format_limit()
    value = args[index]
    if isinstance(value, bool) or not isinstance(value, int):
        _raise_message_format_limit()
    size = abs(value)
    if size > DEFAULT_MAX_RENDER_CHARS:
        _raise_message_format_limit()
    return index + 1, size


def _validate_percent_format(template: str, args: object) -> None:
    """Reject percent-format widths that can allocate beyond the render budget."""
    if not args:
        return
    if len(template) > DEFAULT_MAX_RENDER_CHARS:
        _raise_message_format_limit()

    index = 0
    argument_index = 0
    declared_output_chars = len(template)
    template_length = len(template)
    while index < template_length:
        percent = template.find("%", index)
        if percent < 0:
            return
        index = percent + 1
        if index < template_length and template[index] == "%":
            index += 1
            continue

        mapping_conversion = False
        if index < template_length and template[index] == "(":
            closing = template.find(")", index + 1)
            if closing < 0:
                return
            mapping_conversion = True
            index = closing + 1

        while index < template_length and template[index] in _FORMAT_FLAGS:
            index += 1

        field_width = 0
        field_precision = 0
        if index < template_length and template[index] == "*":
            if mapping_conversion:
                _raise_message_format_limit()
            argument_index, field_width = _consume_dynamic_size(args, argument_index)
            index += 1
        else:
            width_start = index
            while index < template_length and template[index].isdigit():
                index += 1
            if width_start < index:
                width_text = template[width_start:index]
                if _decimal_exceeds_limit(width_text, DEFAULT_MAX_RENDER_CHARS):
                    _raise_message_format_limit()
                field_width = int(width_text)

        if index < template_length and template[index] == ".":
            index += 1
            if index < template_length and template[index] == "*":
                if mapping_conversion:
                    _raise_message_format_limit()
                argument_index, field_precision = _consume_dynamic_size(args, argument_index)
                index += 1
            else:
                precision_start = index
                while index < template_length and template[index].isdigit():
                    index += 1
                if precision_start < index:
                    precision_text = template[precision_start:index]
                    if _decimal_exceeds_limit(precision_text, DEFAULT_MAX_RENDER_CHARS):
                        _raise_message_format_limit()
                    field_precision = int(precision_text)

        declared_output_chars += max(field_width, field_precision)
        if declared_output_chars > DEFAULT_MAX_RENDER_CHARS:
            _raise_message_format_limit()

        while index < template_length and template[index] in _FORMAT_LENGTH_MODIFIERS:
            index += 1

        if index < template_length:
            conversion = template[index]
            index += 1
            if conversion != "%" and not mapping_conversion:
                argument_index += 1


def _replace_record_with_marker(record: logging.LogRecord, message: str) -> None:
    """Replace a rejected record without retaining attacker-controlled values."""
    record.msg = message
    record.args = ()
    record.exc_info = None
    record.exc_text = None
    record.stack_info = None
    record.__dict__.pop("message", None)
    record.__dict__.pop("asctime", None)

    for key in tuple(record.__dict__):
        if key not in _STANDARD_RECORD_ATTRIBUTES:
            record.__dict__[key] = "[REDACTED]"


def _sanitize_value(value: object, cleaner: Cleaner) -> object:
    """Return one bounded logging-safe value using the hardened sanitizer."""
    return LoggingValueSanitizer(cleaner).sanitize(value)


def _sanitize_message(record: logging.LogRecord, sanitizer: LoggingValueSanitizer) -> None:
    """Render and clean a message without exposing failing or truncated arguments."""
    original_message = record.msg
    if type(original_message) is str:
        record.msg = original_message
    else:
        try:
            message_template = str(original_message)
        except Exception:
            message_template = f"<unprintable {type(original_message).__name__}>"
        record.msg = sanitize_output_text(
            message_template,
            allow_newline=True,
            allow_tab=True,
            max_chars=DEFAULT_MAX_RENDER_CHARS,
        )

    try:
        record.args = sanitizer.sanitize_args(record.args)
        _validate_percent_format(record.msg, record.args)
        rendered = record.getMessage()
    except (LogBlockedError, InputLimitExceededError):
        raise
    except Exception:
        rendered = safe_render(
            original_message,
            sanitizer.cleaner,
            max_items=sanitizer.cleaner.policy.max_items,
            max_chars=DEFAULT_MAX_RENDER_CHARS,
        )

    cleaned = sanitizer.cleaner.clean_text(rendered)
    record.msg = sanitize_output_text(
        cleaned,
        max_chars=DEFAULT_MAX_RENDER_CHARS,
    )
    # Formatters must never interpolate the original values a second time.
    record.args = ()


def _sanitize_exception(record: logging.LogRecord, cleaner: Cleaner) -> None:
    """Render, clean, and cache exception text before any formatter sees it."""
    if record.exc_info:
        try:
            rendered = "".join(traceback.format_exception(*record.exc_info)).rstrip()
        except Exception:
            rendered = "[UNAVAILABLE]"
        finally:
            # Prevent a formatter from rebuilding the traceback from the original
            # exception object after a safe value has been produced.
            record.exc_info = None

        cleaned = cleaner.clean_text(rendered)
        record.exc_text = sanitize_output_text(
            cleaned,
            allow_newline=True,
            allow_tab=True,
            max_chars=DEFAULT_MAX_RENDER_CHARS,
        )
    elif record.exc_text:
        rendered = safe_render(
            record.exc_text,
            cleaner,
            max_items=cleaner.policy.max_items,
            max_chars=DEFAULT_MAX_RENDER_CHARS,
        )
        cleaned = cleaner.clean_text(rendered)
        record.exc_text = sanitize_output_text(
            cleaned,
            allow_newline=True,
            allow_tab=True,
            max_chars=DEFAULT_MAX_RENDER_CHARS,
        )


def _sanitize_extra_attributes(record: logging.LogRecord, sanitizer: LoggingValueSanitizer) -> None:
    """Clean user-provided ``extra`` fields in place.

    Each attribute is a named top-level field, so ``sensitive_keys``, field
    rules, path rules, and the allowlist apply exactly as for a mapping key.
    """
    for key in tuple(record.__dict__):
        if key in _STANDARD_RECORD_ATTRIBUTES:
            continue
        record.__dict__[key] = sanitizer.sanitize_field(key, record.__dict__[key])


class _SanitizedSnapshot:
    """The record state a cleaner produced, held by strong references.

    ``get_safe_logger()`` installs the same cleaner on the logger and on every
    handler in its namespace, so a record from that logger is offered to the
    cleaner twice. The second pass is skipped only when the same cleaner
    produced the record's current message, arguments, exception, stack, and
    every extra attribute: if any other filter changed or added a value in
    between, the record is cleaned again.

    Holding the values themselves (not their ``id()``) keeps them alive, so an
    unrelated object can never be mistaken for a sanitized one.
    """

    __slots__ = ("cleaner", "values")

    def __init__(self, cleaner: Cleaner, values: tuple[object, ...]) -> None:
        self.cleaner = cleaner
        self.values = values


_SANITIZED: weakref.WeakKeyDictionary[logging.LogRecord, _SanitizedSnapshot] = (
    weakref.WeakKeyDictionary()
)
_SANITIZED_LOCK = threading.Lock()


def _record_state(record: logging.LogRecord) -> tuple[object, ...]:
    state: list[object] = [
        record.msg,
        record.args,
        record.exc_info,
        record.exc_text,
        record.stack_info,
    ]
    for key, value in record.__dict__.items():
        if key not in _STANDARD_RECORD_ATTRIBUTES:
            state.append(key)
            state.append(value)
    return tuple(state)


def _already_sanitized(record: logging.LogRecord, cleaner: Cleaner) -> bool:
    with _SANITIZED_LOCK:
        snapshot = _SANITIZED.get(record)
    if snapshot is None or snapshot.cleaner is not cleaner:
        return False
    current = _record_state(record)
    previous = snapshot.values
    return len(current) == len(previous) and all(
        now is before for now, before in zip(current, previous, strict=True)
    )


def _remember_sanitized(record: logging.LogRecord, cleaner: Cleaner) -> None:
    snapshot = _SanitizedSnapshot(cleaner, _record_state(record))
    with _SANITIZED_LOCK:
        _SANITIZED[record] = snapshot


def _matches_logger_namespace(record_name: str, logger_prefix: str | None) -> bool:
    """Return whether a record belongs to a configured logger namespace."""
    if logger_prefix is None:
        return True
    return record_name == logger_prefix or record_name.startswith(f"{logger_prefix}.")


@dataclass(slots=True)
class LogPrivacyFilter(logging.Filter):
    """
    Clean every sensitive component of a ``LogRecord`` before formatting.

    Besides the rendered message, the filter sanitizes format arguments,
    exception tracebacks, stack information, and custom ``extra`` attributes.
    ``logger_prefix`` is used internally by ``get_safe_logger()`` when attaching
    a scoped filter to shared handlers so child loggers are protected without
    modifying unrelated namespaces.
    """

    cleaner: Cleaner = field(default_factory=Cleaner)
    drop_blocked: bool | None = None
    logger_prefix: str | None = None

    def filter(self, record: logging.LogRecord) -> bool:
        """Clean the complete record and allow it to be emitted."""
        if not _matches_logger_namespace(record.name, self.logger_prefix):
            return True
        if _already_sanitized(record, self.cleaner):
            return True

        try:
            sanitizer = LoggingValueSanitizer(self.cleaner)
            _sanitize_message(record, sanitizer)
            _sanitize_exception(record, self.cleaner)

            if record.stack_info:
                rendered_stack = safe_render(
                    record.stack_info,
                    self.cleaner,
                    max_items=self.cleaner.policy.max_items,
                    max_chars=DEFAULT_MAX_RENDER_CHARS,
                )
                cleaned_stack = self.cleaner.clean_text(rendered_stack)
                record.stack_info = sanitize_output_text(
                    cleaned_stack,
                    allow_newline=True,
                    allow_tab=True,
                    max_chars=DEFAULT_MAX_RENDER_CHARS,
                )

            _sanitize_extra_attributes(record, sanitizer)
        except LogBlockedError as exc:
            if self.drop_blocked is True:
                return False
            if self.drop_blocked is False:
                raise
            categories = ",".join(exc.categories)
            marker = sanitize_output_text(
                f"[LOGPRIVACY BLOCKED categories={categories}]",
                max_chars=DEFAULT_MAX_RENDER_CHARS,
            )
            _replace_record_with_marker(record, marker)
            _remember_sanitized(record, self.cleaner)
            return True
        except InputLimitExceededError as exc:
            marker = sanitize_output_text(
                f"[LOGPRIVACY INPUT LIMIT EXCEEDED limit={exc.limit}]",
                max_chars=DEFAULT_MAX_RENDER_CHARS,
            )
            _replace_record_with_marker(record, marker)
            _remember_sanitized(record, self.cleaner)
            return True

        _remember_sanitized(record, self.cleaner)
        return True


def _iter_effective_handlers(logger: logging.Logger) -> Iterator[logging.Handler]:
    """Yield each handler that can receive records from ``logger`` exactly once."""
    seen: set[int] = set()
    current: logging.Logger | None = logger

    while current is not None:
        for handler in current.handlers:
            handler_id = id(handler)
            if handler_id not in seen:
                seen.add(handler_id)
                yield handler

        if not current.propagate:
            break
        current = current.parent


def _iter_namespace_handlers(logger: logging.Logger) -> Iterator[logging.Handler]:
    """Yield effective and descendant-owned handlers for one logger namespace."""
    seen: set[int] = set()

    for handler in _iter_effective_handlers(logger):
        seen.add(id(handler))
        yield handler

    root_logger = logging.getLogger()
    prefix = None if logger is root_logger else f"{logger.name}."
    for candidate in tuple(logging.Logger.manager.loggerDict.values()):
        if not isinstance(candidate, logging.Logger) or candidate is logger:
            continue
        if prefix is not None and not candidate.name.startswith(prefix):
            continue

        for handler in candidate.handlers:
            handler_id = id(handler)
            if handler_id not in seen:
                seen.add(handler_id)
                yield handler


def install_handler_filters(
    logger: logging.Logger,
    *,
    cleaner: Cleaner,
    drop_blocked: bool | None,
) -> None:
    """Protect configured handlers for ``logger`` and all of its child loggers."""
    root_logger = logging.getLogger()
    logger_prefix = None if logger is root_logger else logger.name

    for handler in _iter_namespace_handlers(logger):
        existing = next(
            (
                candidate
                for candidate in handler.filters
                if isinstance(candidate, LogPrivacyFilter)
                and candidate.logger_prefix == logger_prefix
            ),
            None,
        )
        if existing is None:
            handler.addFilter(
                LogPrivacyFilter(
                    cleaner=cleaner,
                    drop_blocked=drop_blocked,
                    logger_prefix=logger_prefix,
                )
            )
        else:
            existing.cleaner = cleaner
            existing.drop_blocked = drop_blocked
