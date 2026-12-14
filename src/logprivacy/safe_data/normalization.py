"""JSON-safe structured sanitization."""

from __future__ import annotations

import json as _json
import math
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import date as Date
from datetime import datetime as DateTime
from datetime import time as Time
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from logprivacy.adapters import AdapterRegistry
from logprivacy.adapters.registry import _AdapterResolution
from logprivacy.cleaner import Cleaner
from logprivacy.field_rules import FieldRule
from logprivacy.internal.structured_policy import (
    OMIT,
    REMOVED_PLACEHOLDER,
    TRUNCATED_FIELD_PLACEHOLDER,
    StructuredDecision,
    StructuredPolicy,
    _OmitSentinel,
    apply_field_action,
    is_definitely_scalar,
    mask_field_value,
)
from logprivacy.internal.traversal import (
    ERROR_MAPPING_KEY,
    LIMIT_ADAPTER_ERROR,
    LIMIT_ITERATION_ERROR,
    LIMIT_MAX_DEPTH,
    LIMIT_RECURSIVE,
    LIMIT_REPRESENTATION_ERROR,
    LIMIT_UNSUPPORTED_TYPE,
    LIMIT_UNTRUSTED_MAPPING_KEY,
    MAX_DEPTH_PLACEHOLDER,
    RECURSIVE_PLACEHOLDER,
    TRUNCATED_MAPPING_KEY,
    TRUNCATED_PLACEHOLDER,
    UNAVAILABLE_PLACEHOLDER,
    BoundedIteration,
    TraversalState,
    safe_mapping_key_text,
    visiting,
)
from logprivacy.path_rules.rules import PathRule, _TraversalPath
from logprivacy.policy import CleanerPolicy
from logprivacy.result import SafeDataResult, SafeDataStats
from logprivacy.typing import JSONValue

NON_FINITE_NUMBER_PLACEHOLDER = "[NON_FINITE_NUMBER]"
__all__ = [
    "NON_FINITE_NUMBER_PLACEHOLDER",
    "REMOVED_PLACEHOLDER",
    "TRUNCATED_FIELD_PLACEHOLDER",
    "to_safe_data",
    "to_safe_data_with_result",
]

_EXACT_BYTE_TYPES = frozenset({bytes, bytearray, memoryview})
_SAFE_TYPE_NAME_PATTERN = re.compile(r"[^A-Za-z0-9_.-]+")


_OMIT = OMIT


def to_safe_data(
    value: object,
    *,
    policy: CleanerPolicy | None = None,
    adapters: AdapterRegistry | None = None,
) -> JSONValue:
    """Return a sanitized value made only of JSON-compatible Python types.

    Unknown objects fail closed as ``"[UNSUPPORTED:TypeName]"``. Converter
    results from ``adapters`` are processed again by the same sanitization
    pipeline and are never trusted as already safe.

    For richer output including completeness, limitations, and stats, use
    ``to_safe_data_with_result()``.
    """
    return to_safe_data_with_result(value, policy=policy, adapters=adapters).cleaned


def to_safe_data_with_result(
    value: object,
    *,
    policy: CleanerPolicy | None = None,
    adapters: AdapterRegistry | None = None,
) -> SafeDataResult:
    """Return sanitized data together with completeness, limitations, and stats."""
    effective_policy = CleanerPolicy.default() if policy is None else policy
    effective_adapters = AdapterRegistry.default() if adapters is None else adapters.copy()
    normalizer = _SafeDataNormalizer(effective_policy, effective_adapters)
    return normalizer.normalize_with_result(value)


@dataclass(slots=True)
class _NormalizationCounters:
    """Mutable counters local to one normalization call."""

    masked: int = 0
    removed: int = 0
    truncated: int = 0
    unsupported: int = 0
    adapter_errors: int = 0
    field_rule_matches: int = 0
    path_rule_matches: int = 0
    not_allowed: int = 0
    pseudonymized: int = 0

    def to_stats(self) -> SafeDataStats:
        return SafeDataStats(
            masked=self.masked,
            removed=self.removed,
            truncated=self.truncated,
            unsupported=self.unsupported,
            adapter_errors=self.adapter_errors,
            field_rule_matches=self.field_rule_matches,
            path_rule_matches=self.path_rule_matches,
            not_allowed=self.not_allowed,
            pseudonymized=self.pseudonymized,
        )


@dataclass(slots=True)
class _SafeDataNormalizer:
    policy: CleanerPolicy
    adapters: AdapterRegistry
    _cleaner: Cleaner = field(init=False, repr=False)
    _structured: StructuredPolicy = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._cleaner = Cleaner(policy=self.policy)
        self._structured = self._cleaner._structured

    def normalize_with_result(self, value: object) -> SafeDataResult:
        state = TraversalState(remaining_items=self.policy.max_items)
        counters = _NormalizationCounters()
        cleaned = self._normalize(value, depth=0, state=state, counters=counters)
        return SafeDataResult(
            cleaned=cleaned,
            complete=state.complete,
            limitations=tuple(state.limitations),
            stats=counters.to_stats(),
        )

    def _normalize(
        self,
        value: object,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        path: _TraversalPath = (),
    ) -> JSONValue:
        if depth > self.policy.max_depth:
            state.mark_limit(LIMIT_MAX_DEPTH)
            return MAX_DEPTH_PLACEHOLDER

        value_type = type(value)

        # Exact primitive types are reserved and never intercepted by adapters.
        if value is None or value_type is bool:
            return cast(JSONValue, value)
        if value_type is int:
            return cast(JSONValue, value)
        if value_type is float:
            float_value = cast(float, value)
            return float_value if math.isfinite(float_value) else NON_FINITE_NUMBER_PLACEHOLDER
        if value_type is str:
            return self._clean_text(cast(str, value), counters=counters)
        if value_type in _EXACT_BYTE_TYPES:
            return self._clean_text(
                bytes(cast(Any, value)).decode("utf-8", errors="replace"), counters=counters
            )

        # Resolve custom adapters before structural isinstance checks so custom
        # subclasses can override their native structural fallback.
        resolution: _AdapterResolution = self.adapters._resolve_result(value)
        if resolution.resolution_failed:
            state.mark_limit(LIMIT_ADAPTER_ERROR)
            counters.adapter_errors += 1
        elif resolution.converter is not None:
            return self._normalize_with_adapter(
                value,
                resolution,
                depth=depth,
                state=state,
                counters=counters,
                path=path,
            )

        if isinstance(value, str):
            return self._clean_text(value, counters=counters)
        if isinstance(value, Mapping):
            return self._normalize_mapping(
                value,
                depth=depth,
                state=state,
                counters=counters,
                parent_path=path,
            )
        if isinstance(value, (list, tuple)):
            return self._normalize_sequence(
                value,
                depth=depth,
                state=state,
                counters=counters,
                parent_path=path,
            )
        if isinstance(value, (set, frozenset)):
            return self._normalize_set(
                value,
                depth=depth,
                state=state,
                counters=counters,
                parent_path=path,
            )
        if is_dataclass(value) and not isinstance(value, type):
            return self._normalize_dataclass(
                value,
                depth=depth,
                state=state,
                counters=counters,
                parent_path=path,
            )
        if isinstance(value, Enum):
            return self._normalize(
                value.value,
                depth=depth + 1,
                state=state,
                counters=counters,
                path=path,
            )
        if isinstance(value, Decimal):
            return (
                self._clean_text(str(value), counters=counters)
                if value.is_finite()
                else NON_FINITE_NUMBER_PLACEHOLDER
            )
        if isinstance(value, DateTime):
            return self._clean_text(value.isoformat(), counters=counters)
        if isinstance(value, Date):
            return self._clean_text(value.isoformat(), counters=counters)
        if isinstance(value, Time):
            return self._clean_text(value.isoformat(), counters=counters)
        if isinstance(value, UUID):
            return self._clean_text(str(value), counters=counters)
        if isinstance(value, Path):
            return self._clean_text(value.as_posix(), counters=counters)
        if isinstance(value, BaseException):
            return self._normalize_exception(
                value,
                depth=depth,
                state=state,
                counters=counters,
                parent_path=path,
            )

        state.mark_limit(LIMIT_UNSUPPORTED_TYPE)
        counters.unsupported += 1
        return f"[UNSUPPORTED:{_safe_type_name(value)}]"

    def _normalize_with_adapter(
        self,
        value: object,
        resolution: _AdapterResolution,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        path: _TraversalPath = (),
    ) -> JSONValue:
        converter = resolution.converter
        assert converter is not None

        with visiting(state.active, value) as entered:
            if not entered:
                state.mark_limit(LIMIT_RECURSIVE)
                return RECURSIVE_PLACEHOLDER

            try:
                converted_value = converter(value)
            except Exception:
                return self._adapter_failure(value, state=state, counters=counters)

            if converted_value is value:
                return self._adapter_failure(value, state=state, counters=counters)

            return self._normalize(
                converted_value,
                depth=depth + 1,
                state=state,
                counters=counters,
                path=path,
            )

    @staticmethod
    def _adapter_failure(
        value: object,
        *,
        state: TraversalState,
        counters: _NormalizationCounters,
    ) -> str:
        state.mark_limit(LIMIT_ADAPTER_ERROR)
        counters.adapter_errors += 1
        counters.unsupported += 1
        return f"[UNSUPPORTED:{_safe_type_name(value)}]"

    def _normalize_mapping(
        self,
        mapping: Mapping[Any, Any],
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath = (),
    ) -> dict[str, JSONValue]:
        with visiting(state.active, mapping) as entered:
            if not entered:
                state.mark_limit(LIMIT_RECURSIVE)
                return {ERROR_MAPPING_KEY: RECURSIVE_PLACEHOLDER}

            cleaned: dict[str, JSONValue] = {}
            items: BoundedIteration[tuple[Any, Any]] = BoundedIteration(
                mapping, items=True, consume=state.consume_item
            )
            for key, item in items:
                key_text, trusted_key = safe_mapping_key_text(key)
                output_key = _unique_json_key(
                    self._clean_text(key_text, counters=counters), cleaned
                )

                if not trusted_key:
                    # The value is fail-closed masked without traversing the branch.
                    # Report that limitation so ``complete`` never claims the whole
                    # input was inspected.
                    state.mark_limit(LIMIT_UNTRUSTED_MAPPING_KEY)
                    cleaned[output_key] = self._mask_field_value(item, counters=counters)
                    continue

                result = self._process_named_field(
                    key_text,
                    item,
                    depth=depth + 1,
                    state=state,
                    counters=counters,
                    path=(*parent_path, key_text),
                    sensitive_key=self.policy.is_sensitive_key(key),
                )
                if not isinstance(result, _OmitSentinel):
                    cleaned[output_key] = result

            if items.outcome == "failed":
                state.mark_limit(LIMIT_ITERATION_ERROR)
                cleaned[ERROR_MAPPING_KEY] = UNAVAILABLE_PLACEHOLDER
            elif items.outcome == "budget":
                cleaned[TRUNCATED_MAPPING_KEY] = TRUNCATED_PLACEHOLDER
            return cleaned

    def _normalize_dataclass(
        self,
        value: object,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath = (),
    ) -> dict[str, JSONValue]:
        with visiting(state.active, value) as entered:
            if not entered:
                state.mark_limit(LIMIT_RECURSIVE)
                return {ERROR_MAPPING_KEY: RECURSIVE_PLACEHOLDER}

            cleaned: dict[str, JSONValue] = {}
            field_infos: BoundedIteration[Any] = BoundedIteration(
                _DataclassFields(value), consume=state.consume_item
            )
            for field_info in field_infos:
                key_text = field_info.name
                output_key = _unique_json_key(
                    self._clean_text(key_text, counters=counters), cleaned
                )
                try:
                    field_value = getattr(value, key_text)
                except Exception:
                    state.mark_limit(LIMIT_REPRESENTATION_ERROR)
                    cleaned[output_key] = UNAVAILABLE_PLACEHOLDER
                    continue

                result = self._process_named_field(
                    key_text,
                    field_value,
                    depth=depth + 1,
                    state=state,
                    counters=counters,
                    path=(*parent_path, key_text),
                    sensitive_key=self.policy.is_sensitive_key(key_text),
                )
                if not isinstance(result, _OmitSentinel):
                    cleaned[output_key] = result

            if field_infos.outcome == "failed":
                state.mark_limit(LIMIT_ITERATION_ERROR)
                cleaned[ERROR_MAPPING_KEY] = UNAVAILABLE_PLACEHOLDER
            elif field_infos.outcome == "budget":
                cleaned[TRUNCATED_MAPPING_KEY] = TRUNCATED_PLACEHOLDER
            return cleaned

    def _normalize_sequence(
        self,
        sequence: Sequence[Any],
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath = (),
    ) -> list[JSONValue]:
        return self._normalize_items(
            sequence,
            depth=depth,
            state=state,
            counters=counters,
            parent_path=parent_path,
            sort=False,
        )

    def _normalize_set(
        self,
        values: set[Any] | frozenset[Any],
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath = (),
    ) -> list[JSONValue]:
        return self._normalize_items(
            values,
            depth=depth,
            state=state,
            counters=counters,
            parent_path=parent_path,
            sort=True,
        )

    def _normalize_items(
        self,
        values: Iterable[Any],
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath,
        sort: bool,
    ) -> list[JSONValue]:
        """Normalize sequence or set items; ``sort`` gives sets a stable order.

        Source indices are assigned before any item is omitted, so exact path
        rules such as ``items.1`` stay stable when ``items.0`` is removed.
        """
        with visiting(state.active, values) as entered:
            if not entered:
                state.mark_limit(LIMIT_RECURSIVE)
                return [RECURSIVE_PLACEHOLDER]

            cleaned: list[JSONValue] = []
            items: BoundedIteration[Any] = BoundedIteration(values, consume=state.consume_item)
            for index, item in enumerate(items):
                result = self._process_child(
                    item,
                    depth=depth + 1,
                    state=state,
                    counters=counters,
                    path=(*parent_path, index),
                )
                if not isinstance(result, _OmitSentinel):
                    cleaned.append(result)

            if items.outcome == "failed":
                state.mark_limit(LIMIT_ITERATION_ERROR)
                cleaned.append(UNAVAILABLE_PLACEHOLDER)
            elif items.outcome == "budget":
                cleaned.append(TRUNCATED_PLACEHOLDER)
            return sorted(cleaned, key=_json_sort_key) if sort else cleaned

    def _normalize_exception(
        self,
        value: BaseException,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        parent_path: _TraversalPath = (),
    ) -> dict[str, JSONValue]:
        with visiting(state.active, value) as entered:
            if not entered:
                state.mark_limit(LIMIT_RECURSIVE)
                return {"type": _safe_type_name(value), "message": RECURSIVE_PLACEHOLDER}

            type_name = _safe_type_name(value)
            try:
                message: object = str(value)
            except Exception:
                state.mark_limit(LIMIT_REPRESENTATION_ERROR)
                message = UNAVAILABLE_PLACEHOLDER

            result: dict[str, JSONValue] = {}
            for field_name, field_value in (("type", type_name), ("message", message)):
                processed = self._process_named_field(
                    field_name,
                    field_value,
                    depth=depth + 1,
                    state=state,
                    counters=counters,
                    path=(*parent_path, field_name),
                    sensitive_key=self.policy.is_sensitive_key(field_name),
                )
                if not isinstance(processed, _OmitSentinel):
                    result[field_name] = processed
            return result

    def _process_named_field(
        self,
        field_name: str,
        field_value: object,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        path: _TraversalPath,
        sensitive_key: bool = False,
    ) -> JSONValue | _OmitSentinel:
        """Apply path and field policies to one named child."""
        return self._process_child(
            field_value,
            depth=depth,
            state=state,
            counters=counters,
            path=path,
            field_name=field_name,
            sensitive_key=sensitive_key,
        )

    def _process_child(
        self,
        value: object,
        *,
        depth: int,
        state: TraversalState,
        counters: _NormalizationCounters,
        path: _TraversalPath,
        field_name: str | None = None,
        sensitive_key: bool = False,
    ) -> JSONValue | _OmitSentinel:
        """Apply structured policies to any child, including sequence elements.

        Source indices are part of ``path`` before any item is omitted. This
        keeps exact rules such as ``items.1`` stable even when ``items.0`` is
        removed by the allowlist.
        """
        decision = self._structured.decide(
            path,
            field_name=field_name,
            value=value,
            sensitive_key=sensitive_key,
        )
        if decision.kind == "omit":
            counters.not_allowed += 1
            return _OMIT

        if decision.kind == "rule":
            if decision.source == "path_rule":
                counters.path_rule_matches += 1
            else:
                counters.field_rule_matches += 1
            processed: JSONValue = self._apply_decision(decision, value, counters=counters)
        elif decision.kind == "sensitive_key":
            processed = self._mask_field_value(value, counters=counters)
        else:
            processed = self._normalize(
                value,
                depth=depth,
                state=state,
                counters=counters,
                path=path,
            )

        if decision.allowlist_prefix and not isinstance(processed, (dict, list)):
            counters.not_allowed += 1
            return _OMIT
        return processed

    def _matching_path_rules(self, path: _TraversalPath) -> tuple[PathRule, ...]:
        """Return all matching path rules in declaration order."""
        return tuple(
            rule
            for rule in self.policy.path_rules
            if isinstance(rule, PathRule) and rule.matches_traversal_path(path)
        )

    def _matching_field_rules(self, field_name: str) -> tuple[FieldRule, ...]:
        """Return all matching field rules in declaration order."""
        return tuple(rule for rule in self.policy.field_rules if rule.matches(field_name))

    def _matching_path_rule(self, path: _TraversalPath) -> PathRule | None:
        """Return the first matching path rule for compatibility with internal callers."""
        return next(iter(self._matching_path_rules(path)), None)

    def _matching_field_rule(self, field_name: str) -> FieldRule | None:
        """Return the first matching field rule for compatibility with internal callers."""
        return next(iter(self._matching_field_rules(field_name)), None)

    def _apply_decision(
        self,
        decision: StructuredDecision,
        value: object,
        *,
        counters: _NormalizationCounters,
    ) -> JSONValue:
        replacement, outcome = apply_field_action(
            decision,
            value,
            policy=self.policy,
            clean_text=lambda text: self._clean_text(text, counters=counters),
        )
        if outcome == "masked":
            counters.masked += 1
        elif outcome == "removed":
            counters.removed += 1
        elif outcome == "truncated":
            counters.truncated += 1
        elif outcome == "pseudonymized":
            counters.pseudonymized += 1
        return replacement

    def _mask_field_value(self, value: object, *, counters: _NormalizationCounters) -> str:
        counters.masked += 1
        return mask_field_value(value, policy=self.policy)

    def _clean_text(self, value: str, *, counters: _NormalizationCounters) -> str:
        result = self._cleaner.clean_with_result(value)
        counters.masked += len(result.findings)
        return result.cleaned


_is_definitely_scalar = is_definitely_scalar


class _DataclassFields:
    """Iterable over a dataclass instance's fields, resolved inside the guard."""

    __slots__ = ("_value",)

    def __init__(self, value: object) -> None:
        self._value = value

    def __iter__(self) -> Iterator[Any]:
        return iter(fields(cast(Any, self._value)))


def _unique_json_key(candidate: str, existing: dict[str, JSONValue]) -> str:
    if candidate not in existing:
        return candidate

    suffix = 2
    while True:
        unique = f"{candidate}#{suffix}"
        if unique not in existing:
            return unique
        suffix += 1


def _json_sort_key(value: JSONValue) -> str:
    return _json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )


def _safe_type_name(value: object) -> str:
    name = type(value).__name__ or "object"
    safe = _SAFE_TYPE_NAME_PATTERN.sub("_", name)[:80]
    return safe or "object"
