"""Shared traversal primitives used by every structured traversal."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from logprivacy.internal.traversal import BoundedIteration, TraversalState, visiting

_SRC = Path(__file__).resolve().parents[2] / "src" / "logprivacy"


class _FailingAfter:
    def __init__(self, good: int) -> None:
        self.good = good

    def __iter__(self) -> Iterator[int]:
        yield from range(self.good)
        raise RuntimeError("hostile iterator")


class _FailingIter:
    def __iter__(self) -> Iterator[int]:
        raise RuntimeError("cannot iterate")


class _FailingItems(dict[str, int]):
    def items(self):  # type: ignore[override]
        raise RuntimeError("cannot list items")


def _budget(limit: int) -> TraversalState:
    return TraversalState(remaining_items=limit)


def test_complete_iteration() -> None:
    items: BoundedIteration[int] = BoundedIteration([1, 2, 3], _budget(10).consume_item)

    assert list(items) == [1, 2, 3]
    assert items.outcome == "complete"


def test_mapping_items_are_iterated_inside_the_guard() -> None:
    items: BoundedIteration[tuple[str, int]] = BoundedIteration(
        {"a": 1}, _budget(10).consume_item, items=True
    )
    assert list(items) == [("a", 1)]

    failing: BoundedIteration[tuple[str, int]] = BoundedIteration(
        _FailingItems(), _budget(10).consume_item, items=True
    )
    assert list(failing) == []
    assert failing.outcome == "failed"


@pytest.mark.parametrize("source", [_FailingIter(), _FailingAfter(2)])
def test_failures_end_iteration_with_failed_outcome(source: object) -> None:
    items: BoundedIteration[int] = BoundedIteration(source, _budget(10).consume_item)

    consumed = list(items)

    assert items.outcome == "failed"
    assert consumed in ([], [0, 1])


def test_budget_is_shared_and_reported() -> None:
    state = _budget(3)
    first: BoundedIteration[int] = BoundedIteration([1, 2], state.consume_item)
    second: BoundedIteration[int] = BoundedIteration([3, 4, 5], state.consume_item)

    assert list(first) == [1, 2]
    assert list(second) == [3]
    assert second.outcome == "budget"
    assert state.limitations == ["max_items"]


def test_stop_is_checked_before_pulling_the_next_item() -> None:
    pulled: list[int] = []

    def source() -> Iterator[int]:
        for value in range(5):
            pulled.append(value)
            yield value

    seen: list[int] = []
    items: BoundedIteration[int] = BoundedIteration(
        source(), _budget(10).consume_item, stop=lambda: len(seen) >= 2
    )
    for value in items:
        seen.append(value)

    assert items.outcome == "stopped"
    assert pulled == [0, 1]


def test_loop_body_exceptions_propagate() -> None:
    items: BoundedIteration[int] = BoundedIteration([1, 2], _budget(10).consume_item)

    with pytest.raises(ValueError):
        for _ in items:
            raise ValueError("from the caller")


def test_visiting_detects_cycles_and_always_releases() -> None:
    active: set[int] = set()
    value: list[int] = []

    with visiting(active, value) as entered:
        assert entered is True
        with visiting(active, value) as reentered:
            assert reentered is False
        assert id(value) in active
    assert active == set()

    with pytest.raises(RuntimeError), visiting(active, value):
        raise RuntimeError("traversal failed")
    assert active == set()


def test_cycle_tracking_is_only_implemented_in_the_shared_helper() -> None:
    offenders = [
        path.relative_to(_SRC).as_posix()
        for path in _SRC.rglob("*.py")
        if path.name != "traversal.py" and ".active.add(" in path.read_text(encoding="utf-8")
    ]

    assert offenders == []
