"""Shared limits and fail-closed helpers for structured traversal."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Generic, Literal, TypeVar

from logprivacy.internal.audit_location import safe_mapping_key_text as _safe_key_text

MAX_DEPTH_PLACEHOLDER = "[MAX_DEPTH]"
TRUNCATED_PLACEHOLDER = "[TRUNCATED]"
RECURSIVE_PLACEHOLDER = "[RECURSIVE]"
UNAVAILABLE_PLACEHOLDER = "[UNAVAILABLE]"
TRUNCATED_MAPPING_KEY = "[LOGPRIVACY_TRUNCATED]"
ERROR_MAPPING_KEY = "[LOGPRIVACY_ERROR]"

LIMIT_MAX_DEPTH = "max_depth"
LIMIT_MAX_ITEMS = "max_items"
LIMIT_MAX_FINDINGS = "max_findings"
LIMIT_MAX_TEXT_CHARS = "max_text_chars"
LIMIT_ITERATION_ERROR = "iteration_error"
LIMIT_REPRESENTATION_ERROR = "representation_error"
LIMIT_ADAPTER_ERROR = "adapter_error"
LIMIT_UNSUPPORTED_TYPE = "unsupported_type"
LIMIT_RECURSIVE = "recursive_value"
LIMIT_UNTRUSTED_MAPPING_KEY = "untrusted_mapping_key"

_EXACT_SCALAR_TYPES = frozenset({int, float, complex, bool, type(None)})
_T = TypeVar("_T")


@dataclass(slots=True)
class TraversalState:
    """Track one cleaning or audit traversal without leaking source values."""

    remaining_items: int
    remaining_findings: int | None = None
    active: set[int] = field(default_factory=set)
    limitations: list[str] = field(default_factory=list)

    def consume_item(self) -> bool:
        """Consume one global item from the traversal budget."""
        if self.remaining_items <= 0:
            self.mark_limit(LIMIT_MAX_ITEMS)
            return False
        self.remaining_items -= 1
        return True

    def take_findings(self, findings: tuple[_T, ...]) -> tuple[_T, ...]:
        """Return the allowed prefix of findings and record truncation safely."""
        if self.remaining_findings is None:
            return findings
        if self.remaining_findings <= 0:
            if findings:
                self.mark_limit(LIMIT_MAX_FINDINGS)
            return ()
        if len(findings) <= self.remaining_findings:
            self.remaining_findings -= len(findings)
            return findings

        allowed = findings[: self.remaining_findings]
        self.remaining_findings = 0
        self.mark_limit(LIMIT_MAX_FINDINGS)
        return allowed

    def mark_limit(self, reason: str) -> None:
        """Record a non-sensitive limitation once, preserving encounter order."""
        if reason not in self.limitations:
            self.limitations.append(reason)

    @property
    def complete(self) -> bool:
        """Return whether the whole input was inspected within configured limits."""
        return not self.limitations


def safe_mapping_key_text(key: object) -> tuple[str, bool]:
    """Return a bounded key label and whether conversion avoided user code.

    Exact built-in scalar and byte-like keys are trusted because converting them
    cannot invoke user-defined methods. Arbitrary key objects are represented by
    a sanitized type label and must be handled fail-closed by callers.
    """
    key_type = type(key)
    trusted = (
        key_type is str
        or key_type in _EXACT_SCALAR_TYPES
        or key_type
        in {
            bytes,
            bytearray,
            memoryview,
        }
    )
    return _safe_key_text(key), trusted


IterationOutcome = Literal["complete", "failed", "budget", "stopped"]


class visiting:
    """Track ``value`` as being traversed; ``__enter__`` returns ``False`` for a cycle.

    Every traversal uses this single implementation of cycle detection, so a
    container is always released from ``active`` when its traversal ends,
    whether it returns normally or raises. A slotted class is used instead of
    ``contextlib.contextmanager`` because it runs once per container.
    """

    __slots__ = ("_active", "_value_id", "_entered")

    def __init__(self, active: set[int], value: object) -> None:
        self._active = active
        self._value_id = id(value)
        self._entered = False

    def __enter__(self) -> bool:
        if self._value_id in self._active:
            return False
        self._active.add(self._value_id)
        self._entered = True
        return True

    def __exit__(self, *exc_info: object) -> None:
        if self._entered:
            self._active.discard(self._value_id)


class BoundedIteration(Generic[_T]):
    """Iterate untrusted containers defensively under a shared item budget.

    ``source`` (or ``source.items()`` when ``items=True``) is iterated inside
    the guard, so a failing ``items()`` or ``__iter__`` is handled like a
    failing ``__next__``. Iteration ends when:

    - the source is exhausted (``outcome == "complete"``);
    - creating or advancing the iterator raises (``"failed"``);
    - ``consume()`` returns ``False`` for the next item (``"budget"``);
    - ``stop()`` returns ``True`` before the next item is requested
      (``"stopped"``).

    Exceptions raised by the loop body are not intercepted. Callers inspect
    ``outcome`` after the loop to emit their own fail-closed marker.
    """

    __slots__ = ("_source", "_items", "_consume", "_stop", "outcome")

    def __init__(
        self,
        source: Any,
        consume: Callable[[], bool],
        *,
        items: bool = False,
        stop: Callable[[], bool] | None = None,
    ) -> None:
        self._source = source
        self._items = items
        self._consume = consume
        self._stop = stop
        self.outcome: IterationOutcome = "complete"

    def __iter__(self) -> Iterator[_T]:
        self.outcome = "complete"
        if self._stop is not None:
            yield from self._iterate_with_stop(self._stop)
            return
        consume = self._consume
        try:
            for item in self._source.items() if self._items else self._source:
                if not consume():
                    self.outcome = "budget"
                    return
                yield item
        except Exception:
            self.outcome = "failed"

    def _iterate_with_stop(self, stop: Callable[[], bool]) -> Iterator[_T]:
        # ``stop`` is checked before each item is requested, so an exhausted
        # output budget never pulls another value from an untrusted iterator.
        consume = self._consume
        try:
            iterator: Iterator[_T] = iter(self._source.items() if self._items else self._source)
        except Exception:
            self.outcome = "failed"
            return
        while True:
            if stop():
                self.outcome = "stopped"
                return
            try:
                item = next(iterator)
            except StopIteration:
                return
            except Exception:
                self.outcome = "failed"
                return
            if not consume():
                self.outcome = "budget"
                return
            yield item
