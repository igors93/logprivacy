"""Shared structured-field policy decisions used by every traversal.

``field_rules``, ``path_rules``, ``allowlist`` and ``sensitive_keys`` live on
``CleanerPolicy`` and must mean the same thing whichever API applies the policy:
``clean()``, ``audit()``/``assert_clean()``, ``to_safe_data()``, JSONL helpers,
the logging filter, and ``safe_print()``. This module holds the single
implementation of the precedence rules and of the field actions so those
entry points cannot drift apart.

Precedence for one child at ``path`` (named by ``field_name`` when it is a
mapping key, dataclass field, or record attribute):

1. a matching ``block`` path rule, then a matching ``block`` field rule;
2. the allowlist (an output boundary: paths it does not cover are omitted);
3. the first matching non-block path rule;
4. the first matching non-block field rule;
5. ``sensitive_keys``;
6. ordinary traversal of the value.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence, Set
from dataclasses import dataclass
from datetime import date, datetime, time
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast
from uuid import UUID

from logprivacy.exceptions import LogBlockedError
from logprivacy.exceptions.errors import PseudonymizationConfigurationError
from logprivacy.masking.value import mask_sensitive_value
from logprivacy.path_rules.allowlist import _AllowlistMatcher
from logprivacy.path_rules.rules import PathRule, _TraversalPath

if TYPE_CHECKING:
    from logprivacy.field_rules import FieldRule
    from logprivacy.policy import CleanerPolicy

REMOVED_PLACEHOLDER = "[REMOVED]"
TRUNCATED_FIELD_PLACEHOLDER = "[TRUNCATED]"

DecisionKind = Literal["traverse", "omit", "rule", "sensitive_key"]
RuleSource = Literal["path_rule", "field_rule", ""]
ActionOutcome = Literal["masked", "removed", "truncated", "kept", "pseudonymized"]

_EXACT_BYTE_TYPES = frozenset({bytes, bytearray, memoryview})
_TEXT_LIKE_TYPES = frozenset({str, bytes, bytearray, memoryview})


class _OmitSentinel:
    """Marker returned by traversals for a child that must not be emitted."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "OMIT"


OMIT = _OmitSentinel()


@dataclass(frozen=True, slots=True)
class StructuredDecision:
    """What a traversal must do with one child value.

    ``allowlist_prefix`` is true when the child path is only a parent prefix of
    an allowlisted path. Such a child may be emitted only as a container that
    leads to allowed descendants; any scalar result must be omitted.
    """

    kind: DecisionKind
    action: str = ""
    max_chars: int | None = None
    category: str = ""
    source: RuleSource = ""
    allowlist_prefix: bool = False


_TRAVERSE = StructuredDecision("traverse")
_TRAVERSE_PREFIX = StructuredDecision("traverse", allowlist_prefix=True)
_SENSITIVE = StructuredDecision("sensitive_key")
_SENSITIVE_PREFIX = StructuredDecision("sensitive_key", allowlist_prefix=True)
_OMIT_DECISION = StructuredDecision("omit")


class StructuredPolicy:
    """Pre-compiled view of a policy's structured controls."""

    __slots__ = ("_policy", "_path_rules", "_field_rules", "_allowlist", "_allowlist_active")

    def __init__(self, policy: CleanerPolicy) -> None:
        self._policy = policy
        self._path_rules: tuple[PathRule, ...] = tuple(
            rule for rule in policy.path_rules if isinstance(rule, PathRule)
        )
        self._field_rules: tuple[FieldRule, ...] = tuple(policy.field_rules)
        self._allowlist_active = policy.allowlist is not None
        self._allowlist = _AllowlistMatcher(policy.allowlist or ())

    @property
    def active(self) -> bool:
        """Return whether any path-aware control is configured.

        When false, ``decide()`` reduces to the ``sensitive_keys`` check, so
        traversals may skip building paths entirely.
        """
        return bool(self._path_rules or self._field_rules or self._allowlist_active)

    def decide(
        self,
        path: _TraversalPath,
        *,
        field_name: str | None,
        value: object,
        sensitive_key: bool = False,
    ) -> StructuredDecision:
        """Return the policy decision for one child at ``path``."""
        path_rules = tuple(rule for rule in self._path_rules if rule.matches_traversal_path(path))
        field_rules: tuple[FieldRule, ...] = ()
        if field_name is not None and self._field_rules:
            field_rules = tuple(rule for rule in self._field_rules if rule.matches(field_name))

        # ``block`` is a security boundary, not an ordinary first-match action:
        # neither an earlier mask/remove rule nor the allowlist may bypass it.
        for rule in path_rules:
            if rule.action == "block":
                return _rule_decision(rule, "path_rule")
        for field_rule in field_rules:
            if field_rule.action == "block":
                return _rule_decision(field_rule, "field_rule")

        # The allowlist is an output boundary: once blocking rules had their
        # chance, a path it does not cover must not be reintroduced by any rule.
        prefix_only = False
        if self._allowlist_active:
            match = self._allowlist.match_path(path)
            if match == "none":
                return _OMIT_DECISION
            if match == "prefix":
                if is_definitely_scalar(value):
                    return _OMIT_DECISION
                prefix_only = True

        for rule in path_rules:
            if rule.action != "block":
                return _rule_decision(rule, "path_rule", allowlist_prefix=prefix_only)

        if field_name is not None:
            for field_rule in field_rules:
                if field_rule.action != "block":
                    return _rule_decision(field_rule, "field_rule", allowlist_prefix=prefix_only)
            if sensitive_key:
                return _SENSITIVE_PREFIX if prefix_only else _SENSITIVE

        return _TRAVERSE_PREFIX if prefix_only else _TRAVERSE


def _rule_decision(
    rule: PathRule | FieldRule,
    source: RuleSource,
    *,
    allowlist_prefix: bool = False,
) -> StructuredDecision:
    return StructuredDecision(
        kind="rule",
        action=rule.action,
        max_chars=rule.max_chars,
        category=rule.category,
        source=source,
        allowlist_prefix=allowlist_prefix,
    )


def apply_field_action(
    decision: StructuredDecision,
    value: object,
    *,
    policy: CleanerPolicy,
    clean_text: Callable[[str], str],
) -> tuple[str, ActionOutcome]:
    """Apply a ``rule`` decision to ``value`` and return its safe replacement.

    ``clean_text`` cleans text that is kept (``truncate``), so text rules still
    apply to the retained prefix. ``block`` raises ``LogBlockedError``.
    """
    action = decision.action
    if action == "block":
        raise LogBlockedError(
            "LogPrivacy blocked a field by policy",
            categories=("field",),
        )
    if action == "remove":
        return REMOVED_PLACEHOLDER, "removed"
    if action == "truncate":
        text = _text_of(value)
        if text is None or decision.max_chars is None:
            return TRUNCATED_FIELD_PLACEHOLDER, "truncated"
        cleaned = clean_text(text)
        if len(cleaned) <= decision.max_chars:
            return cleaned, "kept"
        return cleaned[: decision.max_chars] + TRUNCATED_FIELD_PLACEHOLDER, "truncated"
    if action == "pseudonymize":
        pseudonymizer = policy.pseudonymizer
        if pseudonymizer is None:
            raise PseudonymizationConfigurationError(
                "pseudonymize action requires a pseudonymizer configured via "
                "policy.with_pseudonymizer(HMACMaskingStrategy(key=...))"
            )
        text = _pseudonymizable_text(value)
        if text is None:
            return mask_field_value(value, policy=policy), "masked"
        return pseudonymizer.mask_value(text, decision.category or "credential"), "pseudonymized"
    return mask_field_value(value, policy=policy), "masked"


def mask_field_value(value: object, *, policy: CleanerPolicy) -> str:
    """Mask a value selected by a structured rule or a sensitive key."""
    return mask_sensitive_value(
        value,
        category="credential",
        rule_name="field_rule",
        reason="value belongs to a sensitive structured field",
        policy=policy,
    )


def audit_text_for_rule(decision: StructuredDecision, value: object) -> str | None:
    """Return the text an audit must still scan for a ``rule`` decision.

    Only ``truncate`` emits part of the original value; every other action
    replaces it entirely.
    """
    if decision.action != "truncate":
        return None
    return _text_of(value)


def is_container(value: object) -> bool:
    """Return whether a traversal descends into ``value`` as structured data."""
    if type(value) in _TEXT_LIKE_TYPES or isinstance(value, str):
        return False
    return isinstance(value, (Mapping, Sequence, Set))


def is_definitely_scalar(value: object) -> bool:
    """Return whether ``value`` cannot contain an allowlisted descendant.

    Exact primitive types and built-in scalar value objects are safe to classify
    immediately. Unknown custom objects are not classified as scalar here
    because a registered adapter may convert them into a mapping or sequence;
    their result is checked after processing instead.
    """
    value_type = type(value)
    if value is None or value_type in {bool, int, float, *_TEXT_LIKE_TYPES}:
        return True
    return isinstance(value, (Enum, Decimal, datetime, date, time, UUID, Path))


def _text_of(value: object) -> str | None:
    value_type = type(value)
    if value_type is str:
        return cast(str, value)
    if value_type in _EXACT_BYTE_TYPES:
        return bytes(cast(Any, value)).decode("utf-8", errors="replace")
    return None


def _pseudonymizable_text(value: object) -> str | None:
    text = _text_of(value)
    if text is not None:
        return text
    if type(value) in (int, float):
        return str(value)
    return None
