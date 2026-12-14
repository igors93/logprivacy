"""Bounded, fail-closed sanitization for values stored in ``LogRecord`` objects."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from logprivacy.cleaner import Cleaner
from logprivacy.internal.rendering import (
    DEFAULT_MAX_RENDER_CHARS,
    safe_render,
    sanitize_output_text,
)
from logprivacy.internal.structured_policy import (
    OMIT,
    REMOVED_PLACEHOLDER,
    StructuredDecision,
    apply_field_action,
)
from logprivacy.internal.traversal import (
    ERROR_MAPPING_KEY,
    MAX_DEPTH_PLACEHOLDER,
    RECURSIVE_PLACEHOLDER,
    TRUNCATED_MAPPING_KEY,
    TRUNCATED_PLACEHOLDER,
    UNAVAILABLE_PLACEHOLDER,
    TraversalState,
    safe_mapping_key_text,
)
from logprivacy.masking.value import mask_sensitive_value
from logprivacy.path_rules.rules import _TraversalPath

_EXACT_BYTE_TYPES = frozenset({bytes, bytearray, memoryview})
_EXACT_SCALAR_TYPES = frozenset({int, float, complex, bool, type(None)})
_MIN_CONTAINER_BUDGET = 8


@dataclass(slots=True)
class LoggingValueSanitizer:
    """Create logging-safe copies under shared item, depth, and text budgets."""

    cleaner: Cleaner
    max_chars: int = DEFAULT_MAX_RENDER_CHARS
    state: TraversalState = field(init=False)
    remaining_chars: int = field(init=False)

    def __post_init__(self) -> None:
        if isinstance(self.max_chars, bool) or not isinstance(self.max_chars, int):
            raise TypeError("max_chars must be an integer")
        if self.max_chars <= 0:
            raise ValueError("max_chars must be greater than zero")

        self.state = TraversalState(remaining_items=self.cleaner.policy.max_items)
        self.remaining_chars = self.max_chars

    def sanitize_args(self, value: Any) -> Any:
        """Sanitize format arguments while preserving named interpolation keys.

        Each positional argument is its own structured root, so a mapping passed
        as ``%s`` is matched by path rules and the allowlist exactly as when it
        is passed to ``clean()``. Named arguments are fields of the root.
        """
        if isinstance(value, Mapping):
            return self.sanitize(value, depth=0, preserve_mapping_keys=True)
        if type(value) is tuple:
            return self._sanitize_sequence(value, depth=0, path=(), index_paths=False)
        return self.sanitize(value, depth=0)

    def sanitize_field(self, name: str, value: Any) -> Any:
        """Sanitize one named top-level field such as a ``LogRecord`` extra.

        Fields the allowlist omits are replaced with ``[REMOVED]`` instead of
        being deleted, so format strings that reference them keep working.
        """
        policy = self.cleaner.policy
        structured = self.cleaner._structured
        sensitive = policy.is_sensitive_key(name)
        if structured.active:
            decision = structured.decide(
                (name,),
                field_name=name,
                value=value,
                sensitive_key=sensitive,
            )
            result = self._sanitize_structured_child(decision, value, depth=0, path=(name,))
            return self._marker(REMOVED_PLACEHOLDER) if result is OMIT else result
        if sensitive:
            return self._mask(value)
        return self.sanitize(value)

    def sanitize(
        self,
        value: Any,
        *,
        depth: int = 0,
        preserve_mapping_keys: bool = False,
        path: _TraversalPath = (),
    ) -> Any:
        """Return a bounded value containing only formatter-safe components."""
        if depth > self.cleaner.policy.max_depth:
            return self._marker(MAX_DEPTH_PLACEHOLDER)

        value_type = type(value)
        if value_type is str:
            return self._clean_text(cast(str, value))

        if value_type in _EXACT_BYTE_TYPES:
            decoded = bytes(value).decode("utf-8", errors="replace")
            return self._clean_text(decoded)

        if value_type is range:
            self._charge(len(repr(value)))
            return value

        if value_type in _EXACT_SCALAR_TYPES:
            self._charge(len(repr(value)))
            return value

        if isinstance(value, Mapping):
            return self._sanitize_mapping(
                value,
                depth=depth,
                preserve_mapping_keys=preserve_mapping_keys,
                path=path,
            )

        if isinstance(value, Sequence):
            return self._sanitize_sequence(value, depth=depth, path=path)

        rendered = safe_render(
            value,
            self.cleaner,
            max_items=max(1, min(self.cleaner.policy.max_items, self.state.remaining_items or 1)),
            max_chars=max(1, self.remaining_chars),
        )
        return self._consume_rendered(rendered)

    def _sanitize_mapping(
        self,
        value: Mapping[Any, Any],
        *,
        depth: int,
        preserve_mapping_keys: bool,
        path: _TraversalPath = (),
    ) -> dict[Any, Any]:
        value_id = id(value)
        if value_id in self.state.active:
            return {ERROR_MAPPING_KEY: self._marker(RECURSIVE_PLACEHOLDER)}

        self.state.active.add(value_id)
        cleaned: dict[Any, Any] = {}
        try:
            try:
                iterator = iter(value.items())
            except Exception:
                return {ERROR_MAPPING_KEY: self._marker(UNAVAILABLE_PLACEHOLDER)}

            while True:
                if self.remaining_chars < _MIN_CONTAINER_BUDGET:
                    cleaned[self._unique_key(TRUNCATED_MAPPING_KEY, cleaned)] = self._marker(
                        TRUNCATED_PLACEHOLDER
                    )
                    break

                try:
                    key, item = next(iterator)
                except StopIteration:
                    break
                except Exception:
                    cleaned[self._unique_key(ERROR_MAPPING_KEY, cleaned)] = self._marker(
                        UNAVAILABLE_PLACEHOLDER
                    )
                    break

                if not self.state.consume_item():
                    cleaned[self._unique_key(TRUNCATED_MAPPING_KEY, cleaned)] = self._marker(
                        TRUNCATED_PLACEHOLDER
                    )
                    break

                key_text, trusted_key = safe_mapping_key_text(key)
                decision: StructuredDecision | None = None
                if trusted_key and self.cleaner._structured.active:
                    decision = self.cleaner._structured.decide(
                        (*path, key_text),
                        field_name=key_text,
                        value=item,
                        sensitive_key=self.cleaner.policy.is_sensitive_key(key_text),
                    )
                    if decision.kind == "omit" and not preserve_mapping_keys:
                        continue

                if preserve_mapping_keys and trusted_key:
                    preferred_key: Any = key
                else:
                    preferred_key = self.cleaner._sanitize_location_text(key_text)
                output_key = self._unique_key(preferred_key, cleaned)
                self._charge(self._safe_key_cost(output_key) + 4)

                if decision is not None:
                    result = self._sanitize_structured_child(
                        decision,
                        item,
                        depth=depth + 1,
                        path=(*path, key_text),
                    )
                    if result is OMIT:
                        if preserve_mapping_keys:
                            # Named interpolation keys must stay resolvable.
                            cleaned[output_key] = self._marker(REMOVED_PLACEHOLDER)
                        continue
                    cleaned[output_key] = result
                elif not trusted_key or self.cleaner.policy.is_sensitive_key(key_text):
                    cleaned[output_key] = self._mask(item)
                else:
                    cleaned[output_key] = self.sanitize(
                        item, depth=depth + 1, path=(*path, key_text)
                    )

            return cleaned
        finally:
            self.state.active.discard(value_id)

    def _sanitize_sequence(
        self,
        value: Sequence[Any],
        *,
        depth: int,
        path: _TraversalPath = (),
        index_paths: bool = True,
    ) -> Any:
        value_id = id(value)
        if value_id in self.state.active:
            marker = self._marker(RECURSIVE_PLACEHOLDER)
            return (marker,) if isinstance(value, tuple) else [marker]

        self.state.active.add(value_id)
        cleaned: list[Any] = []
        try:
            try:
                iterator = iter(value)
            except Exception:
                cleaned.append(self._marker(UNAVAILABLE_PLACEHOLDER))
                return tuple(cleaned) if isinstance(value, tuple) else cleaned

            index = 0
            while True:
                if self.remaining_chars < _MIN_CONTAINER_BUDGET:
                    cleaned.append(self._marker(TRUNCATED_PLACEHOLDER))
                    break

                try:
                    item = next(iterator)
                except StopIteration:
                    break
                except Exception:
                    cleaned.append(self._marker(UNAVAILABLE_PLACEHOLDER))
                    break

                if not self.state.consume_item():
                    cleaned.append(self._marker(TRUNCATED_PLACEHOLDER))
                    break

                self._charge(2)
                child_path = (*path, index) if index_paths else path
                index += 1
                if index_paths and self.cleaner._structured.active:
                    decision = self.cleaner._structured.decide(
                        child_path, field_name=None, value=item
                    )
                    result = self._sanitize_structured_child(
                        decision,
                        item,
                        depth=depth + 1,
                        path=child_path,
                    )
                    if result is not OMIT:
                        cleaned.append(result)
                    continue
                cleaned.append(self.sanitize(item, depth=depth + 1, path=child_path))

            return tuple(cleaned) if isinstance(value, tuple) else cleaned
        finally:
            self.state.active.discard(value_id)

    def _sanitize_structured_child(
        self,
        decision: StructuredDecision,
        value: Any,
        *,
        depth: int,
        path: _TraversalPath,
    ) -> Any:
        """Sanitize one child under a structured decision; may return ``OMIT``."""
        if decision.kind == "omit":
            return OMIT
        if decision.kind == "rule":
            replacement, _ = apply_field_action(
                decision,
                value,
                policy=self.cleaner.policy,
                clean_text=self.cleaner.clean_text,
            )
            result: Any = self._consume_rendered(replacement)
        elif decision.kind == "sensitive_key":
            result = self._mask(value)
        else:
            result = self.sanitize(value, depth=depth, path=path)

        if decision.allowlist_prefix and not isinstance(result, (dict, list, tuple)):
            return OMIT
        return result

    def _mask(self, value: Any) -> str:
        masked = mask_sensitive_value(
            value,
            category="credential",
            rule_name="logging_extra",
            reason="value belongs to a sensitive or untrusted logging mapping key",
            policy=self.cleaner.policy,
        )
        self._charge(len(masked))
        return masked

    def _clean_text(self, value: str) -> str:
        cleaned = self.cleaner.clean_text(value)
        return self._consume_rendered(
            sanitize_output_text(
                cleaned,
                max_chars=max(1, self.remaining_chars),
            )
        )

    def _consume_rendered(self, value: str) -> str:
        if self.remaining_chars <= 0:
            return TRUNCATED_PLACEHOLDER
        bounded = sanitize_output_text(value, max_chars=max(1, self.remaining_chars))
        self._charge(len(bounded))
        return bounded

    def _marker(self, value: str) -> str:
        if self.remaining_chars <= 0:
            return TRUNCATED_PLACEHOLDER
        bounded = value[: self.remaining_chars]
        self._charge(len(bounded))
        return bounded

    def _charge(self, amount: int) -> None:
        self.remaining_chars = max(0, self.remaining_chars - max(0, amount))

    @staticmethod
    def _safe_key_cost(key: Any) -> int:
        key_type = type(key)
        if key_type is str:
            return len(cast(str, key))
        if key_type in _EXACT_SCALAR_TYPES:
            return len(repr(key))
        if key_type in _EXACT_BYTE_TYPES:
            return len(bytes(key))
        return len(type(key).__name__) + 2

    @staticmethod
    def _unique_key(candidate: Any, cleaned: dict[Any, Any]) -> Any:
        if candidate not in cleaned:
            return candidate
        if type(candidate) is not str:
            return candidate

        suffix = 2
        while True:
            unique = f"{candidate}#{suffix}"
            if unique not in cleaned:
                return unique
            suffix += 1
