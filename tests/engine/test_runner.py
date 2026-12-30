"""The incident runner: stages persist, run once in their window, survive restarts and move with pauses."""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.db import ShiftRecord, StageRecord, Store, from_ts, ts
from siemsim.engine import registry
from siemsim.engine.family import KeyEvent, plan_incident
from siemsim.engine.runner import IncidentRunner
from siemsim.engine.spl import spl_for
from siemsim.formats.records import RecordCounter, restamp
from siemsim.formats.validate import parse_fields
from siemsim.timeutil import TimeWindow
from tests.engine.dummy import DummyFamily
from tests.generator.test_loop import FakeSink, make_loop, real_engine

START = datetime(2026, 12, 9, 15, 5, 0, 250000, tzinfo=timezone.utc)  # 9:05 in Chicago, a Wednesday
SHIFT_START, SHIFT_END = START - timedelta(minutes=5), START + timedelta(minutes=85)
LATEST_END = SHIFT_END - timedelta(minutes=10)
MINUTE = timedelta(minutes=1)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
WHOAMI = r"C:\Windows\System32\whoami.exe"


class Clock:
    def __init__(self, now: datetime):
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def make_plans(world, family, tier, count):
    return [plan_incident(family, world, 1000 + n, START + n * timedelta(minutes=7), LATEST_END, tier, False,
                          f"inc-test-{n}") for n in range(count)]


def setup(store, world, tz, family=DummyFamily(client="mfg"), *, tier=2, count=1, records=None, clock=None):
    records = RecordCounter() if records is None else records
    shift_id = store.create_shift(SHIFT_START, SHIFT_END, tier, 90)
    runner = IncidentRunner(world, store, tz, records, ProcessTable(), clock=clock or Clock(START))
    plans = make_plans(world, family, tier, count)
    runner.activate(plans, shift_id)
    return runner, plans, shift_id, records


def step(runner, records, window):
    """What the loop does with one window: due(), number the events as they go out, sent() once Splunk took them."""
    groups = restamp(runner.due(window), records)
    runner.sent(groups)
    return groups


def around(moment, before=timedelta(seconds=30), after=timedelta(seconds=30)):
    return TimeWindow(moment - before, moment + after)


def windows(start, end, size=MINUTE):
    while start < end:
        yield TimeWindow(start, min(end, start + size))
        start += size


def events_of(groups):
    return [e for g in groups for e in g.events]


def test_activate_persists_incidents_stages_and_intel(store, world, tz):
    runner, plans, shift_id, _ = setup(store, world, tz, DummyFamily(client="mfg", intel=True), count=2)
    assert store.active_shift() == ShiftRecord(shift_id, SHIFT_START, SHIFT_END, None, 2, 90, 0.0, "active")
    records = store.incidents_for_shift(shift_id)
    assert [r.id for r in records] == ["inc-test-0", "inc-test-1"]
    for record, plan in zip(records, plans):
        assert (record.shift_id, record.family_id, record.is_twin, record.client, record.tier, record.plan_seed) == \
            (shift_id, "dummy_family", False, "mfg", 2, plan.plan_seed)
        assert (record.start_at, record.latest_end, record.end_at, record.status) == \
            (plan.start, LATEST_END, LATEST_END, "active")
        assert record.truth == plan.truth and record.truth.users and record.truth.ideal_response
        assert record.stages == [StageRecord(s.seq, s.at, s.name, "planned", s.techniques, s.entities)
                                 for s in plan.stages]
        assert store.incident(record.id) == record
        entry = plan.intel[0]
        assert store.intel_get(entry.indicator) == entry
    assert any(p.intel[0].tags and p.intel[0].first_seen for p in plans)  # a reported entry round-trips too
    assert store.intel_get("198.51.100.77") is None
    with pytest.raises(KeyError):
        store.incident("inc-missing")


def test_due_runs_stages_in_window_once(store, world, tz):
    runner, plans, _, records = setup(store, world, tz, count=2)
    first = plans[0].stages[0]
    window = around(first.at)
    groups = runner.due(window)
    assert len(groups) == 1 and {e.host for e in events_of(groups)} == first.entities - plans[0].truth.users
    assert all(window.start <= e.time < window.end for e in events_of(groups))
    assert runner.due(window) == []  # handed out and not yet sent: not played twice
    runner.sent(restamp(groups, records))
    runner.sent([])  # one sent() per due(), in order
    assert step(runner, records, window) == []
    assert [s.status for s in store.incident("inc-test-0").stages] == ["ran", "planned", "planned"]
    # a long window plays every stage in it once, oldest first
    late = TimeWindow(window.end, LATEST_END)
    groups = step(runner, records, late)
    starts = [g.events[0].time for g in groups]
    assert starts == sorted(starts) and len(groups) == 5
    assert all(s.status == "ran" for i in ("inc-test-0", "inc-test-1") for s in store.incident(i).stages)
    assert step(runner, records, TimeWindow(SHIFT_START, SHIFT_END)) == []


def test_due_records_key_events_with_spl(store, world, tz):
    family = DummyFamily(client="mfg")
    plan = make_plans(world, family, 2, 1)[0]
    (host,) = plan.stages[0].entities - plan.truth.users
    records = RecordCounter({f"{host}|{SYSMON}": 500, f"{host}|Security": 7000})  # Splunk already has numbers
    runner, plans, _, _ = setup(store, world, tz, family, records=records)
    groups = step(runner, records, around(plans[0].stages[0].at))
    final = groups[0].events[-1]  # the dummy marks the Sysmon event
    assert "<EventRecordID>501</EventRecordID>" in final.raw
    (key,) = store.key_events("inc-test-0")
    assert key == KeyEvent(final.time, final.host, final.source, f"{WHOAMI} ran on {host}", spl_for(final))
    assert "EventRecordID=501" in key.spl
    assert store.incident("inc-test-0").truth.key_events == [key]


def test_stage_events_after_window_wait_in_pending(store, world, tz):
    runner, plans, _, records = setup(store, world, tz, DummyFamily(client="mfg", span=True), tier=1)
    at = plans[0].stages[0].at
    first = around(at, after=MINUTE)
    groups = step(runner, records, first)
    assert events_of(groups) and all(at <= e.time < first.end for e in events_of(groups))
    held = store.query("SELECT at FROM pending_events ORDER BY at")
    assert len(held) == 10  # five more runs of the command, two events each
    second = TimeWindow(first.end, at + 3 * MINUTE)
    out = runner.due(second)
    assert len(events_of(out)) == 2 and runner.due(second) == []  # handed out once, even before it's sent
    runner.sent(restamp(out, records))
    runner.sent([])
    later = events_of(out)
    for window in windows(second.end, at + 12 * MINUTE):
        out = events_of(step(runner, records, window))
        assert all(window.start <= e.time < window.end for e in out)  # nothing reaches Splunk before it happens
        later += out
    assert len(later) == 10 and not store.query("SELECT * FROM pending_events")
    keys = store.key_events("inc-test-0")
    host = later[-1].host
    assert [k.description for k in keys] == [f"{WHOAMI} ran on {host}", f"{WHOAMI} ran again on {host}"]
    assert keys[1] == KeyEvent(later[-1].time, later[-1].host, later[-1].source, keys[1].description,
                               spl_for(later[-1]))


def test_incident_groups_are_essential(store, world, tz):
    runner, plans, _, records = setup(store, world, tz, DummyFamily(client="mfg", span=True))
    at = plans[0].stages[0].at
    groups = step(runner, records, around(at))
    groups += step(runner, records, TimeWindow(at + timedelta(seconds=30), at + 11 * MINUTE))  # held events too
    assert len(groups) >= 2 and all(g.essential for g in groups)


def run_shift(path, world, tz, family, *, stop_after=None, lose_window=False):
    """Play a whole shift's incident window by window. With stop_after, the process stops after that many windows
    (with lose_window, after due() but before Splunk took the window) and a fresh runner restores."""
    store = Store(path)
    store.migrate()
    runner, plans, _, records = setup(store, world, tz, family)
    saved = records.to_dict()
    out = []
    for n, window in enumerate(windows(SHIFT_START, SHIFT_END)):
        if n == stop_after:
            if lose_window:
                runner.due(window)  # handed out, never sent: the process stopped first
            records = RecordCounter.from_dict(saved)  # what the loop saved with its watermark
            runner = IncidentRunner(world, store, tz, records, ProcessTable(), clock=Clock(window.start))
            runner.restore()
        out += events_of(step(runner, records, window))
        saved = records.to_dict()
    result = out, store.key_events("inc-test-0"), [s.status for s in store.incident("inc-test-0").stages]
    store.close()
    return result


def test_restore_replans_and_skips_ran_stages(tmp_path, world, tz, monkeypatch):
    family = DummyFamily(client="mfg", span=True)
    monkeypatch.setattr(registry, "_FAMILIES", {family.family_id: family})
    whole = run_shift(tmp_path / "whole.db", world, tz, family)
    assert whole[2] == ["ran", "ran", "ran"] and len(whole[1]) == 6
    first = make_plans(world, family, 2, 1)[0].stages[0].at
    stop = int((first - SHIFT_START) / MINUTE) + 2  # the first stage has run; its later events are still held
    assert run_shift(tmp_path / "stopped.db", world, tz, family, stop_after=stop) == whole
    assert run_shift(tmp_path / "lost.db", world, tz, family, stop_after=stop, lose_window=True) == whole


def test_gap_moves_pending_stages_and_shift_end(store, world, tz):
    clock = Clock(START)
    runner, plans, shift_id, records = setup(store, world, tz, DummyFamily(client="mfg", span=True), clock=clock)
    stages = plans[0].stages
    gap_start = stages[0].at + (stages[1].at - stages[0].at) / 2
    step(runner, records, TimeWindow(START, gap_start))
    held = store.query("SELECT at FROM pending_events ORDER BY at")
    gap = timedelta(minutes=30)
    clock.now = gap_start + gap
    runner.on_gap(gap)
    record = store.incident("inc-test-0")
    assert [s.at for s in record.stages] == [stages[0].at, stages[1].at + gap, stages[2].at + gap]
    assert [s.status for s in record.stages] == ["ran", "planned", "planned"]
    assert (record.latest_end, record.end_at) == (LATEST_END, LATEST_END + gap)
    shift = store.active_shift()
    assert (shift.id, shift.planned_end, shift.paused_seconds) == (shift_id, SHIFT_END + gap, 1800)
    assert store.query("SELECT at FROM pending_events ORDER BY at") == held  # held events keep their times
    for window in windows(gap_start, stages[1].at + gap - timedelta(seconds=30)):  # the backfill over the pause
        step(runner, records, window)
    assert store.incident("inc-test-0").stages[1].status == "planned"  # it moved, so it didn't play at its old time
    moved = events_of(step(runner, records, around(stages[1].at + gap)))
    assert store.incident("inc-test-0").stages[1].status == "ran"
    assert moved and min(e.time for e in moved) >= stages[1].at + gap
    clock.now += 5 * MINUTE
    runner.on_gap(5 * MINUTE)  # pauses add up
    assert store.active_shift().paused_seconds == 2100
    assert store.incident("inc-test-0").stages[2].at == stages[2].at + gap + 5 * MINUTE


def test_restore_uses_moved_stage_times(store, world, tz, monkeypatch):
    family = DummyFamily(client="mfg")
    monkeypatch.setattr(registry, "_FAMILIES", {family.family_id: family})
    clock = Clock(START)
    runner, plans, _, records = setup(store, world, tz, family, clock=clock)
    stages = plans[0].stages
    gap_start = stages[0].at + (stages[1].at - stages[0].at) / 2
    step(runner, records, TimeWindow(START, gap_start))
    gap = timedelta(minutes=30)
    clock.now = gap_start + gap
    runner.on_gap(gap)
    fresh = IncidentRunner(world, store, tz, records, ProcessTable(), clock=clock)
    fresh.restore()
    assert step(fresh, records, around(stages[1].at)) == []
    moved = events_of(step(fresh, records, around(stages[1].at + gap)))
    assert moved and min(e.time for e in moved) >= stages[1].at + gap
    assert [s.at for s in store.incident("inc-test-0").stages] == [stages[0].at, stages[1].at + gap,
                                                                    stages[2].at + gap]


def test_end_shift_skips_pending_stages(store, world, tz):
    runner, plans, shift_id, records = setup(store, world, tz, DummyFamily(client="mfg", span=True), count=2)
    step(runner, records, around(plans[0].stages[0].at))
    assert store.query("SELECT * FROM pending_events")
    runner.end_shift(shift_id)
    records_after = store.incidents_for_shift(shift_id)
    assert [[s.status for s in r.stages] for r in records_after] == [["ran", "skipped", "skipped"],
                                                                      ["skipped", "skipped", "skipped"]]
    assert all(r.status == "ended" for r in records_after)
    assert not store.query("SELECT * FROM pending_events")  # the ended incident sends nothing more
    assert step(runner, records, TimeWindow(SHIFT_START, SHIFT_END + timedelta(hours=1))) == []
    assert store.active_shift().id == shift_id  # ending the shift's record is the shift's business
    store.end_shift_record(shift_id, SHIFT_END)
    assert store.active_shift() is None
    assert store.shift(shift_id) == ShiftRecord(shift_id, SHIFT_START, SHIFT_END, SHIFT_END, 2, 90, 0.0, "ended")


def test_stage_session_numbers_continue_the_shared_counter(store, world, tz):
    firewall = world.client("mfg").firewall
    records = RecordCounter({f"{firewall}|session": 1000})  # the baseline's sessions so far
    runner, plans, _, _ = setup(store, world, tz, DummyFamily(client="mfg", ips=True), tier=1, records=records)
    groups = step(runner, records, around(plans[0].stages[0].at))
    assert any(e.sourcetype == "fortigate_utm" for e in events_of(groups))
    host = next(e.host for e in events_of(groups) if e.sourcetype == "XmlWinEventLog")
    counts = records.to_dict()
    assert counts[f"{firewall}|session"] == 1001  # the IPS log took the next session number, not a private one
    assert counts[f"{host}|Security"] == 1  # Windows numbers come only from the loop's numbering


def test_sent_needs_the_groups_due_handed_out(store, world, tz):
    runner, plans, _, records = setup(store, world, tz)
    groups = runner.due(around(plans[0].stages[0].at))
    with pytest.raises(ValueError, match="sent"):
        runner.sent(groups + groups)
    runner.sent(restamp(groups, records))  # the handout is still there for the right groups
    assert store.key_events("inc-test-0")


def test_end_shift_while_a_window_is_out(store, world, tz):
    """The console ends the shift between the generator's due() and Splunk taking the window."""
    runner, plans, shift_id, records = setup(store, world, tz, DummyFamily(client="mfg", span=True))
    groups = runner.due(around(plans[0].stages[0].at))
    runner.end_shift(shift_id)
    runner.sent(restamp(groups, records))
    assert [s.status for s in store.incident("inc-test-0").stages] == ["ran", "skipped", "skipped"]  # it did run
    assert not store.query("SELECT * FROM pending_events")  # but its later events never will
    assert len(store.key_events("inc-test-0")) == 1


@pytest.mark.parametrize("now_registered", [None, DummyFamily(client="mfg", fixed_gaps=True),
                                            DummyFamily(client="mfg", one_response=True)],
                         ids=["family gone", "plans other times", "plans another answer key"])
def test_restore_stops_incidents_it_cant_plan_the_same_way(store, world, tz, monkeypatch, caplog, now_registered):
    runner, plans, shift_id, records = setup(store, world, tz)
    monkeypatch.setattr(registry, "_FAMILIES", {"dummy_family": now_registered} if now_registered else {})
    fresh = IncidentRunner(world, store, tz, records, ProcessTable(), clock=Clock(START))
    with caplog.at_level(logging.WARNING):
        fresh.restore()
    assert "inc-test-0" in caplog.text and "dummy_family" in caplog.text
    assert [s.status for s in store.incident("inc-test-0").stages] == ["skipped"] * 3
    assert store.incident("inc-test-0").status == "ended"
    assert step(fresh, records, TimeWindow(SHIFT_START, SHIFT_END)) == []


def test_contain_persists_and_restore_reloads_it(store, world, tz, monkeypatch):
    family = DummyFamily(client="mfg")
    monkeypatch.setattr(registry, "_FAMILIES", {family.family_id: family})  # so the fresh runner can replan it
    runner, plans, _, records = setup(store, world, tz, family)
    inc = plans[0].incident_id   # "inc-test-0"
    runner.contain(inc, "MFG-FS01", "host", "isolate_host", START)

    (c,) = store.containments_for_incident(inc)
    assert (c.incident_id, c.entity, c.kind, c.action, c.at) == (inc, "MFG-FS01", "host", "isolate_host", START)

    fresh = IncidentRunner(world, store, tz, records, ProcessTable(), clock=Clock(START))
    fresh.restore()
    assert [a.entity for a in fresh._containments.get(inc, [])] == ["MFG-FS01"]


def test_containing_an_entity_suppresses_its_future_stage(store, world, tz):
    runner, plans, _, records = setup(store, world, tz)          # tier 2: three stages
    inc, stages = plans[0].incident_id, plans[0].stages
    host = next(iter(stages[2].entities - plans[0].truth.users))  # stage 3's host
    mid = stages[1].at + (stages[2].at - stages[1].at) / 2        # after stage 2, before stage 3
    runner.contain(inc, host, "host", "isolate_host", mid)
    step(runner, records, TimeWindow(SHIFT_START, SHIFT_END))
    assert [s.status for s in store.incident(inc).stages] == ["ran", "ran", "prevented"]


def test_late_containment_does_not_suppress(store, world, tz):
    runner, plans, _, records = setup(store, world, tz)
    inc, stages = plans[0].incident_id, plans[0].stages
    host = next(iter(stages[2].entities - plans[0].truth.users))
    runner.contain(inc, host, "host", "isolate_host", stages[2].at + MINUTE)  # too late
    step(runner, records, TimeWindow(SHIFT_START, SHIFT_END))
    assert [s.status for s in store.incident(inc).stages] == ["ran", "ran", "ran"]


def test_restart_keeps_suppression(store, world, tz, monkeypatch):
    family = DummyFamily(client="mfg")
    monkeypatch.setattr(registry, "_FAMILIES", {family.family_id: family})
    runner, plans, _, records = setup(store, world, tz, family)
    inc, stages = plans[0].incident_id, plans[0].stages
    host = next(iter(stages[2].entities - plans[0].truth.users))
    mid = stages[1].at + (stages[2].at - stages[1].at) / 2
    runner.contain(inc, host, "host", "isolate_host", mid)
    step(runner, records, TimeWindow(SHIFT_START, stages[1].at + timedelta(seconds=30)))  # stages 1-2 run
    fresh = IncidentRunner(world, store, tz, records, ProcessTable(), clock=Clock(START))
    fresh.restore()                                              # containment reloaded from the store
    step(fresh, records, TimeWindow(stages[1].at + timedelta(seconds=30), SHIFT_END))
    assert [s.status for s in store.incident(inc).stages] == ["ran", "ran", "prevented"]


def test_store_times_are_utc_text(store):
    local = datetime(2026, 12, 9, 9, 0, 0, 1, tzinfo=ZoneInfo("America/Chicago"))
    assert ts(local) == "2026-12-09T15:00:00.000001Z" and from_ts(ts(local)) == local
    with pytest.raises(ValueError):
        ts(local.replace(tzinfo=None))
    shift_id = store.create_shift(local, local + timedelta(minutes=90), 1, 90)
    assert store.shift(shift_id).started_at == local


def test_runner_feeds_the_generator_loop(store, world, tz):
    """With the real loop and baseline: each key event's search matches exactly one event Splunk got, and incident
    events leave no gap or repeat in any host's record numbers or the firewall's session numbers."""
    records, clock = RecordCounter(), Clock(START - MINUTE)
    runner, plans, _, _ = setup(store, world, tz, DummyFamily(client="mfg", span=True, ips=True), tier=1,
                                records=records, clock=clock)
    sink = FakeSink()
    loop = make_loop(store, tz, sink, baseline=real_engine(world, tz, records), clock=clock, incidents=runner,
                     records=records)
    store.set_meta("watermark", clock.now.isoformat())
    while clock.now < plans[0].stages[0].at + 12 * MINUTE:
        clock.now += MINUTE
        loop.tick()
    sent = [e for batch in sink.sent for e in batch]
    keys = store.key_events("inc-test-0")
    assert len(keys) == 2 and store.incident("inc-test-0").stages[0].status == "ran"
    for key in keys:
        (match,) = [e for e in sent if spl_for(e) == key.spl]  # the search finds one event: the key event
        assert (match.time, match.host, match.source) == (key.at, key.host, key.source)
    numbers, sessions = defaultdict(list), []
    firewall = world.client("mfg").firewall
    for e in sent:
        fields = parse_fields(e)
        if e.sourcetype == "XmlWinEventLog":
            numbers[(e.host, e.source)].append(int(fields["EventRecordID"]))
        elif e.host == firewall and "sessionid" in fields:
            sessions.append((int(fields["sessionid"]), fields.get("attack")))
    assert all(sorted(n) == list(range(1, len(n) + 1)) for n in numbers.values())
    i = next(i for i, (_, attack) in enumerate(sessions) if attack == "Nmap.Script.Scanner")
    assert i > 1 and sessions[i][0] > max(sid for sid, _ in sessions[:i])  # sessions climb past the baseline's
