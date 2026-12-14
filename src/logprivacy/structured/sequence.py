"""Sequence cleaning support."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from logprivacy.internal.structured_policy import OMIT
from logprivacy.internal.traversal import (
    LIMIT_ITERATION_ERROR,
    RECURSIVE_PLACEHOLDER,
    TRUNCATED_PLACEHOLDER,
    UNAVAILABLE_PLACEHOLDER,
    BoundedIteration,
    TraversalState,
    visiting,
)

if TYPE_CHECKING:
    from logprivacy.cleaner import Cleaner
    from logprivacy.path_rules.rules import _TraversalPath


def clean_sequence(
    sequence: Sequence[Any],
    cleaner: Cleaner,
    depth: int,
    state: TraversalState,
    path: _TraversalPath = (),
) -> Any:
    """Return a bounded cleaned sequence with explicit fail-closed markers."""
    as_tuple = isinstance(sequence, tuple)
    with visiting(state.active, sequence) as entered:
        if not entered:
            return (RECURSIVE_PLACEHOLDER,) if as_tuple else [RECURSIVE_PLACEHOLDER]

        cleaned: list[Any] = []
        items: BoundedIteration[Any] = BoundedIteration(sequence, consume=state.consume_item)
        for index, item in enumerate(items):
            if cleaner._structured.active:
                child_path = (*path, index)
                decision = cleaner._structured.decide(child_path, field_name=None, value=item)
                result = cleaner._clean_structured_child(
                    decision,
                    item,
                    depth=depth + 1,
                    state=state,
                    path=child_path,
                )
                if result is not OMIT:
                    cleaned.append(result)
                continue
            cleaned.append(cleaner._clean_value(item, depth=depth + 1, state=state))

        if items.outcome == "failed":
            state.mark_limit(LIMIT_ITERATION_ERROR)
            cleaned.append(UNAVAILABLE_PLACEHOLDER)
        elif items.outcome == "budget":
            cleaned.append(TRUNCATED_PLACEHOLDER)
        return tuple(cleaned) if as_tuple else cleaned
