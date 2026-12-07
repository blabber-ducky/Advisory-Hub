"""The received-date range filter shared by the tracker and the IOC tab.

Dates are calendar days in **UTC**, the same timezone every received time
is displayed in, and both ends are inclusive: `received_to=2026-08-01`
includes an advisory received at 23:59 UTC that day. A range entered
backwards (`from` after `to`) is swapped rather than silently matching
nothing.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, true

__all__ = ["normalise_range", "received_between"]


def normalise_range(
    received_from: date | None, received_to: date | None
) -> tuple[date | None, date | None]:
    if received_from and received_to and received_from > received_to:
        return received_to, received_from
    return received_from, received_to


def received_between(
    column: Any, received_from: date | None, received_to: date | None
) -> ColumnElement[bool]:
    """A `WHERE` clause for `column` (a timestamptz) within the range; `TRUE`
    when neither end is set."""
    received_from, received_to = normalise_range(received_from, received_to)
    clauses: list[ColumnElement[bool]] = []
    if received_from:
        clauses.append(column >= datetime.combine(received_from, time.min, tzinfo=UTC))
    if received_to:
        # Half-open on the next midnight, so the whole of `received_to` counts.
        end = datetime.combine(received_to + timedelta(days=1), time.min, tzinfo=UTC)
        clauses.append(column < end)
    return and_(*clauses) if clauses else true()
