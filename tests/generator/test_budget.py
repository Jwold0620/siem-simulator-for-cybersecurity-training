from datetime import UTC, date, datetime, time, timedelta
from random import Random

from siemsim.activity.rhythm import curve_integral
from siemsim.formats.event import Event, EventGroup, raw_bytes
from siemsim.generator.budget import BACKFILL_SHARE, BudgetGovernor, share
from siemsim.timeutil import TimeWindow

THU = date(2026, 12, 10)
BUDGET = 400_000_000
PIECE = 20_000          # bytes in each stub group
FILLER = "x" * PIECE


def utc(day: date, hours: float) -> datetime:
    return datetime.combine(day, time(), tzinfo=UTC) + timedelta(hours=hours)


def windows(start: datetime, end: datetime, minutes: int) -> list[TimeWindow]:
    step = timedelta(minutes=minutes)
    return [TimeWindow(start + i * step, start + (i + 1) * step) for i in range(int((end - start) / step))]


def offered(w: TimeWindow, tz, factor: float = 2.0) -> list[EventGroup]:
    """Stub groups worth `factor` x the budget over a weekday, shaped like the workday."""
    whole = curve_integral(utc(THU, 0), utc(THU, 24), tz)
    count = round(factor * BUDGET * curve_integral(w.start, w.end, tz) / whole / PIECE)
    step = w.duration / max(count, 1)
    return [EventGroup((Event(w.start + i * step, "firewall", "fortigate_traffic", "stub", "fw", "mfg", FILLER),))
            for i in range(count)]


def day_on_live(governor, store, tz, day=THU):
    admitted = {}
    rng = Random(1)
    for w in windows(utc(day, 0), utc(day, 24), 10):
        kept = governor.admit(offered(w, tz), governor.allowance(w), rng)
        governor.record(raw_bytes(kept), w.start)
        admitted[w.start] = raw_bytes(kept)
    return admitted


def test_live_day_stays_within_budget(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    admitted = day_on_live(governor, store, tz)
    total = sum(admitted.values())
    assert 0.95 * BUDGET <= total <= BUDGET  # it spends the day's budget, and no more
    assert store.ledger_used("2026-12-10") == total

    def local_hour(hour):  # an hour of the Chicago workday
        start = datetime.combine(THU, time(hour), tzinfo=tz).astimezone(UTC)
        return sum(n for at, n in admitted.items() if start <= at < start + timedelta(hours=1))
    assert local_hour(10) > 3 * local_hour(2) > 0  # paced along the workday
    assert local_hour(15) > 3 * local_hour(2)  # a busy morning leaves the afternoon its share


def test_essential_groups_pass_when_budget_exhausted(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    governor.record(BUDGET, utc(THU, 15))
    w = TimeWindow(utc(THU, 16), utc(THU, 16) + timedelta(seconds=10))
    assert governor.allowance(w) == 0
    noise = offered(TimeWindow(utc(THU, 16), utc(THU, 16) + timedelta(minutes=10)), tz)[:5]
    incident = EventGroup(noise[0].events, essential=True)
    groups = [noise[1], incident, noise[2], EventGroup(noise[3].events, essential=True)]
    assert governor.admit(groups, 0, Random(1)) == [incident, groups[3]]  # in the order given
    # with room left, essential groups take theirs first
    assert len(governor.admit(groups, 3 * PIECE, Random(1))) == 3


def test_admit_keeps_everything_that_fits_untouched(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    groups = offered(TimeWindow(utc(THU, 16), utc(THU, 17)), tz)[:50]
    assert governor.admit(groups, 50 * PIECE, Random(1)) == groups
    kept = governor.admit(groups, 20 * PIECE + PIECE // 2, Random(1))
    assert len(kept) == 20 and kept == [g for g in groups if g in kept]  # whole groups, still in time order
    assert governor.admit(groups, 20 * PIECE, Random(2)) != kept  # chosen at random


def backfill(governor, now: datetime, tz, rng) -> int:
    """Startup after downtime: 24 hours of history in 15-minute chunks, all sent now."""
    period = TimeWindow(now - timedelta(hours=24), now)
    left = total = governor.allowance(period, backfill=True)
    for chunk in windows(period.start, period.end, 15):
        kept = governor.admit(offered(chunk, tz), share(left, chunk, period.end, tz), rng)
        governor.record(raw_bytes(kept), now)
        left -= raw_bytes(kept)
    assert left >= 0
    return total - left


def test_backfill_uses_at_most_half_of_remaining(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    governor.record(100_000_000, utc(THU, 14))
    remaining = BUDGET - 100_000_000
    total = governor.allowance(TimeWindow(utc(THU, 15) - timedelta(hours=24), utc(THU, 15)), backfill=True)
    assert total == int(BACKFILL_SHARE * remaining)
    used = backfill(governor, utc(THU, 15), tz, Random(3))
    assert 0.9 * BACKFILL_SHARE * remaining <= used <= BACKFILL_SHARE * remaining
    assert store.ledger_used("2026-12-10") == 100_000_000 + used


def test_backfill_spreads_along_the_curve(store, tz):
    period = TimeWindow(utc(THU, 15) - timedelta(hours=24), utc(THU, 15))
    busy = TimeWindow(utc(THU, 15) - timedelta(hours=2), utc(THU, 15) - timedelta(hours=1, minutes=45))
    quiet = TimeWindow(utc(THU, 9), utc(THU, 9) + timedelta(minutes=15))  # 03:00 in Chicago
    assert share(1_000_000, busy, period.end, tz) > 10 * share(1_000_000, quiet, period.end, tz) > 0
    assert share(1_000_000, TimeWindow(period.end - timedelta(minutes=15), period.end), period.end, tz) == 1_000_000
    assert share(-5_000_000, busy, period.end, tz) == 0  # overspent: nothing more
    late = TimeWindow(period.end - timedelta(minutes=15), period.end + timedelta(minutes=15))
    assert share(1_000_000, late, period.end, tz) == 1_000_000  # never more than all of it


def test_three_backfills_in_one_day_stay_within_budget(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    rng = Random(4)
    for restart in (utc(THU, 2), utc(THU, 9), utc(THU, 16)):
        before = store.ledger_used("2026-12-10")
        used = backfill(governor, restart, tz, rng)
        assert 0 < used <= BACKFILL_SHARE * (BUDGET - before)
        for w in windows(restart, restart + timedelta(hours=1), 10):  # then an hour live before the next restart
            kept = governor.admit(offered(w, tz), governor.allowance(w), rng)
            governor.record(raw_bytes(kept), w.start)
    assert store.ledger_used("2026-12-10") <= BUDGET


def test_new_utc_day_resets_allowance(store, tz):
    governor = BudgetGovernor(BUDGET, store, tz)
    governor.record(7, datetime(2026, 12, 10, 20, 0, tzinfo=tz))  # 8 pm in Chicago is already the 11th in UTC
    assert store.ledger_used("2026-12-11") == 7 and store.ledger_used("2026-12-10") == 0
    governor.record(BUDGET, utc(THU, 23))
    assert governor.allowance(TimeWindow(utc(THU, 23) + timedelta(minutes=50), utc(THU, 24))) == 0
    fresh = governor.allowance(TimeWindow(utc(THU, 24), utc(THU, 24) + timedelta(minutes=10)))
    whole = curve_integral(utc(THU, 24), utc(THU, 48), tz)
    expected = BUDGET * curve_integral(utc(THU, 24), utc(THU, 24) + timedelta(minutes=10), tz) / whole
    assert abs(fresh - expected) <= 1


def test_budget_never_exceeds_the_ceiling(store, tz):
    # settings may never raise the budget above 450 MB, which keeps clear of the Free license's 500
    governor = BudgetGovernor(600_000_000, store, tz)
    period = TimeWindow(utc(THU, 0), utc(THU, 1))
    assert governor.allowance(period, backfill=True) == int(BACKFILL_SHARE * 450_000_000)
