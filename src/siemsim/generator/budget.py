"""The daily data budget. Splunk's Free license allows 500 MB a day and counts data when it is indexed, whatever
its timestamps say, so backfilled history spends today's budget. The license day is the UTC calendar day.

Live windows are paced along the workday curve: each gets the day's remaining budget in proportion to its share of
the curve from its start to the end of the day, so a busy morning cannot spend the afternoon's share. A backfill
may spend at most BACKFILL_SHARE of what remains today, spread over its history by the same curve.
"""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, time, timedelta, timezone
from random import Random
from zoneinfo import ZoneInfo

from siemsim.activity.rhythm import curve_integral
from siemsim.db import Store
from siemsim.formats.event import EventGroup, raw_bytes
from siemsim.timeutil import TimeWindow

BACKFILL_SHARE = 0.5
BUDGET_CEILING = 450_000_000  # settings may never raise the budget past this, well clear of the license's 500 MB


def license_day(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).date().isoformat()


def _day_end(moment: datetime) -> datetime:
    day = moment.astimezone(timezone.utc).date()
    return datetime.combine(day, time(), tzinfo=timezone.utc) + timedelta(days=1)


def share(total: int, window: TimeWindow, until: datetime, tz: ZoneInfo) -> int:
    """The window's part of `total`, a sum meant to last from the window's start until `until`, in proportion to the
    workday curve. The last window before `until` gets all of it; a negative total gives nothing."""
    if total <= 0:
        return 0
    whole = curve_integral(window.start, until, tz)
    if whole <= 0:
        return total
    return int(total * min(1.0, curve_integral(window.start, window.end, tz) / whole))


class BudgetGovernor:
    def __init__(self, daily_budget_bytes: int, store: Store, tz: ZoneInfo):
        self.budget = min(daily_budget_bytes, BUDGET_CEILING)
        self.store, self.tz = store, tz

    def remaining(self, at: datetime) -> int:
        """What is left of the budget on the license day that holds `at`."""
        return max(0, self.budget - self.store.ledger_used(license_day(at)))

    def allowance(self, window: TimeWindow, *, backfill: bool = False) -> int:
        """Bytes of _raw the window may send.

        Live: the window is sent as it ends; it gets the remaining budget of the license day it starts in, in
        proportion to its share of the curve from its start to the end of that day.
        Backfill: the window is the whole stretch of history to fill in, sent now (at its end); the answer is its
        total, BACKFILL_SHARE of what remains today. Spread it over the stretch's chunks with share(), passing what
        is still unspent and the stretch's end.
        """
        if backfill:
            return int(BACKFILL_SHARE * self.remaining(window.end))
        return share(self.remaining(window.start), window, _day_end(window.start), self.tz)

    def admit(self, groups: Sequence[EventGroup], allowance: int, rng: Random) -> list[EventGroup]:
        """Every essential group, then whole non-essential groups chosen at random while they fit, in the order
        given. Everything passes untouched when it all fits."""
        sizes = [raw_bytes([g]) for g in groups]
        if sum(sizes) <= allowance:
            return list(groups)
        room = allowance - sum(n for g, n in zip(groups, sizes) if g.essential)
        keep = {i for i, g in enumerate(groups) if g.essential}
        optional = [i for i, g in enumerate(groups) if not g.essential]
        rng.shuffle(optional)
        for i in optional:
            if sizes[i] <= room:
                keep.add(i)
                room -= sizes[i]
        return [g for i, g in enumerate(groups) if i in keep]

    def record(self, nbytes: int, at: datetime) -> None:
        """Count bytes Splunk indexed at `at` (when they were sent, not what their events say)."""
        self.store.ledger_add(license_day(at), nbytes)
