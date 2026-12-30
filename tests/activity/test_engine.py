from collections import defaultdict
from datetime import UTC, date, datetime, timedelta

from random import Random

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity import lookalikes
from siemsim.activity.engine import BaselineEngine
from siemsim.formats.event import raw_bytes
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields, validate
from siemsim.timeutil import TimeWindow

WED = date(2026, 12, 9)


def window(tz, start, end, day=WED):
    def utc(hours):
        return (datetime(day.year, day.month, day.day, tzinfo=tz) + timedelta(hours=hours)).astimezone(UTC)
    return TimeWindow(utc(start), utc(end))


def engine(world, tz):
    return BaselineEngine(world, tz, RecordCounter(), ProcessTable(world.seed), seed=7)


def test_generate_deterministic(world, tz):
    w = window(tz, 10, 10 + 1 / 6)
    first = [e.raw for g in engine(world, tz).generate(w) for e in g.events]
    second = [e.raw for g in engine(world, tz).generate(w) for e in g.events]
    assert len(first) > 1000 and first == second


def test_generate_sorted_and_valid(world, tz):
    w = window(tz, 10, 10 + 1 / 6)
    groups = engine(world, tz).generate(w)
    evts = [e for g in groups for e in g.events]
    assert all(g.events for g in groups)
    assert [g.events[0].time for g in groups] == sorted(g.events[0].time for g in groups)
    assert all(w.start <= e.time < w.end for e in evts)
    assert [validate(e) for e in evts if validate(e)] == []
    assert {e.client for e in evts} >= {c.key for c in world.clients}  # every client's people
    assert any(parse_fields(e).get("ParentImage", "").endswith("NinjaRMMAgent.exe") for e in evts)  # IT's own work
    # one host's log mixes everyone's events, numbered as Windows writes them: climbing with time, no gaps
    records = defaultdict(list)
    for e in evts:
        if e.sourcetype == "XmlWinEventLog":
            f = parse_fields(e)
            records[(e.host, f["Channel"])].append((e.time, int(f["EventRecordID"])))
    assert len(records[("MFG-DC01", "Security")]) > 20
    for key, found in records.items():
        numbers = [n for _, n in sorted(found)]
        assert numbers == list(range(numbers[0], numbers[0] + len(numbers))), key


def test_density_scales_activity(world, tz):
    w = window(tz, 10, 10.5)
    full = raw_bytes(engine(world, tz).generate(w))
    half = raw_bytes(engine(world, tz).generate(w, density=0.5))
    assert 0.35 <= half / full <= 0.7


def test_generate_includes_the_lookalikes_as_essential(world, tz):
    ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(0))
    first = lookalikes.day_plan(ctx, WED).by_at[0].at
    start = first.replace(second=first.second // 10 * 10, microsecond=0)
    groups = engine(world, tz).generate(TimeWindow(start, start + timedelta(seconds=10)))
    assert [g for g in groups if g.essential]  # the budget can never thin them
