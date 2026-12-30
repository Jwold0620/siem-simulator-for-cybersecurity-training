import json
import logging
import threading
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from random import Random

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.actions.logon import network_logon
from siemsim.activity.rhythm import curve_integral
from siemsim.activity.engine import BaselineEngine
from siemsim.formats.event import Event, EventGroup, raw_bytes
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields
from siemsim.generator.budget import BudgetGovernor
from siemsim.generator.hec import HecError
from siemsim.generator.loop import DEFAULT_BYTES_PER_WEIGHT, GAP_PAUSE, MAX_BACKFILL, GeneratorLoop, NullIncidents

NOW = datetime(2026, 12, 9, 16, 30, tzinfo=UTC)  # Wednesday 10:30 in Chicago
BUDGET = 400_000_000


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class FakeSink:
    def __init__(self, ready_after=1, failures=()):
        self.polls, self.ready_after = 0, ready_after
        self.failures = list(failures)  # per send: None to succeed, or how many events reach Splunk first
        self.attempts, self.sent = [], []

    def wait_ready(self, timeout_s):
        self.polls += 1
        return self.polls >= self.ready_after

    def send(self, events):
        events = list(events)
        self.attempts.append(events)
        if self.failures:
            delivered = self.failures.pop(0)
            if delivered is not None:
                self.sent.append(events[:delivered])
                raise HecError("HEC answered 503", delivered=delivered,
                               delivered_bytes=sum(len(e.raw.encode()) for e in events[:delivered]))
        self.sent.append(events)
        return sum(len(e.raw.encode()) for e in events)

    def times(self):
        return [e.time for batch in self.sent for e in batch]


class StubBaseline:
    """One small event per minute, so long backfills stay cheap; remembers the density it was asked for."""

    def __init__(self):
        self.densities = []

    def generate(self, window, density=1.0):
        self.densities.append(density)
        moment = window.start.replace(second=0, microsecond=0)
        if moment < window.start:
            moment += timedelta(minutes=1)
        groups = []
        while moment < window.end:
            groups.append(EventGroup((Event(moment, "firewall", "fortigate_traffic", "stub", "MFG-FW01", "mfg",
                                            "x" * 100),)))
            moment += timedelta(minutes=1)
        return groups


class ScaledBaseline:
    """Bytes in proportion to the curve and the density, like the real baseline, one event a minute."""

    def __init__(self, tz, bytes_per_weight):
        self.tz, self.bytes_per_weight, self.densities = tz, bytes_per_weight, []

    def generate(self, window, density=1.0):
        self.densities.append(density)
        groups, minute = [], window.start
        while minute < window.end:
            size = round(self.bytes_per_weight * curve_integral(minute, minute + timedelta(minutes=1), self.tz) * density)
            groups.append(EventGroup((Event(minute, "firewall", "fortigate_traffic", "stub", "MFG-FW01", "mfg",
                                            "x" * size),)))
            minute += timedelta(minutes=1)
        return groups


class SpyIncidents(NullIncidents):
    def __init__(self):
        self.gaps, self.windows, self.reports = [], [], 0

    def due(self, window):
        self.windows.append(window)
        return []

    def on_gap(self, gap):
        self.gaps.append(gap)

    def sent(self, groups):
        self.reports += 1


def make_loop(store, tz, sink, baseline=None, clock=None, incidents=None, records=None, budget=BUDGET):
    records = records if records is not None else RecordCounter()
    return GeneratorLoop(store=store, sink=sink, baseline=baseline or StubBaseline(),
                         governor=BudgetGovernor(budget, store, tz), incidents=incidents or NullIncidents(),
                         records=records, clock=clock or Clock(NOW), sink_ready_timeout_s=0)


def real_engine(world, tz, records):
    return BaselineEngine(world, tz, records, ProcessTable(world.seed), seed=7)


def test_startup_waits_for_hec_then_backfills(store, world, tz, caplog):
    store.set_meta("watermark", (NOW - timedelta(hours=3)).isoformat())
    sink, incidents = FakeSink(ready_after=3), SpyIncidents()
    with caplog.at_level(logging.INFO, logger="siemsim.generator.loop"):
        make_loop(store, tz, sink, incidents=incidents).startup()
    assert sink.polls == 3  # Splunk still starting: it waited, and never crashed
    assert sum("still starting" in r.getMessage() for r in caplog.records) == 2  # and said so each time
    said = [r.getMessage() for r in caplog.records]
    assert any("backfilling" in m for m in said) and "streaming live" in said[-1]  # then what it was doing
    assert not any("MB sent since" in m for m in said)  # one line for the backfill, not one per hour of it
    times = sink.times()
    assert len(times) == 180 and min(times) >= NOW - timedelta(hours=3) and max(times) < NOW
    assert store.get_meta("watermark") == NOW.isoformat()
    assert all(w.duration <= timedelta(minutes=15) for w in incidents.windows)  # asked chunk by chunk, like ticks
    assert incidents.windows[0].start == NOW - timedelta(hours=3) and incidents.windows[-1].end == NOW
    assert incidents.gaps == [timedelta(hours=3)]  # the time it was down is a pause
    assert incidents.reports == len(incidents.windows)  # every window's incidents reported once Splunk had it


def test_first_start_backfills_24h(store, world, tz):
    sink = FakeSink()
    make_loop(store, tz, sink).startup()
    times = sink.times()
    assert len(times) == 24 * 60 and min(times) == NOW - MAX_BACKFILL and max(times) < NOW
    assert store.get_meta("watermark") == NOW.isoformat()


def test_gap_over_24h_backfills_only_24h(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(days=3)).isoformat())
    sink = FakeSink()
    make_loop(store, tz, sink).startup()
    times = sink.times()
    assert len(times) == 24 * 60 and min(times) == NOW - MAX_BACKFILL


def test_backfill_spreads_its_allowance_along_the_curve(store, world, tz):
    # half of the day's remaining 2 MB, over a day that would take 3.8 MB: thinned evenly, not spent up front
    store.set_meta("bytes_per_weight", "6000")
    store.ledger_add("2026-12-09", 2_000_000)
    baseline = ScaledBaseline(tz, 6000)
    make_loop(store, tz, FakeSink(), baseline=baseline, budget=4_000_000).startup()
    assert 0.2 < min(baseline.densities) and max(baseline.densities) < 1.2 * min(baseline.densities)
    assert 0.9 * 1_000_000 < store.ledger_used("2026-12-09") - 2_000_000 <= 1_000_000


def test_backfill_stops_at_a_refused_chunk_and_resumes(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(hours=1)).isoformat())
    sink = FakeSink(failures=[None, 0])
    loop = make_loop(store, tz, sink)
    loop.startup()
    assert store.get_meta("watermark") == (NOW - timedelta(minutes=45)).isoformat()  # held at the refused chunk
    loop.tick()
    assert sorted(sink.times()) == [NOW - timedelta(minutes=m) for m in range(60, 0, -1)]  # each minute once
    assert store.get_meta("watermark") == NOW.isoformat()


def test_tick_sends_window_and_advances_watermark(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(seconds=10)).isoformat())
    records = RecordCounter()
    sink = FakeSink()
    loop = make_loop(store, tz, sink, baseline=real_engine(world, tz, records), records=records)
    sent = loop.tick()
    assert sent > 0 and sent == raw_bytes([EventGroup(tuple(sink.sent[0]))])
    assert all(NOW - timedelta(seconds=10) <= t < NOW for t in sink.times())
    assert store.get_meta("watermark") == NOW.isoformat()
    assert store.ledger_used("2026-12-09") == sent
    assert loop.tick() == 0  # nothing new until the clock moves on


def test_tick_floors_the_clock_to_the_grid(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(seconds=10)).isoformat())
    sink = FakeSink()
    make_loop(store, tz, sink, clock=Clock(NOW + timedelta(seconds=7.3))).tick()
    assert store.get_meta("watermark") == NOW.isoformat()  # windows stay on the 10-second grid


def test_tick_after_gap_calls_on_gap(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(minutes=30)).isoformat())
    incidents = SpyIncidents()
    make_loop(store, tz, FakeSink(), incidents=incidents).tick()
    assert incidents.gaps == [timedelta(minutes=30)]
    store.set_meta("watermark", (NOW - timedelta(minutes=2)).isoformat())
    incidents = SpyIncidents()
    make_loop(store, tz, FakeSink(), incidents=incidents).tick()
    assert incidents.gaps == []
    assert GAP_PAUSE == timedelta(minutes=5)


def test_sink_outage_is_not_a_pause(store, world, tz):
    # Splunk refusing data for ten minutes holds the watermark back, but the loop kept running: nothing to pause
    store.set_meta("watermark", NOW.isoformat())
    clock, incidents = Clock(NOW), SpyIncidents()
    sink = FakeSink(failures=[0] * 60)
    loop = make_loop(store, tz, sink, clock=clock, incidents=incidents)
    for _ in range(61):
        clock.now += timedelta(seconds=10)
        loop.tick()
    assert incidents.gaps == [] and store.get_meta("watermark") == clock.now.isoformat()
    assert sorted(sink.times()) == [NOW + timedelta(minutes=m) for m in range(11)]  # no hole, no repeat


def test_sink_failure_keeps_watermark_and_resends(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(seconds=10)).isoformat())
    records = RecordCounter()
    sink = FakeSink(failures=[0])
    loop = make_loop(store, tz, sink, baseline=real_engine(world, tz, records), records=records)
    assert loop.tick() == 0
    assert store.get_meta("watermark") == (NOW - timedelta(seconds=10)).isoformat()
    assert store.get_meta("record_counters") is None and store.ledger_used("2026-12-09") == 0
    assert loop.tick() > 0
    assert [e.raw for e in sink.attempts[1]] == [e.raw for e in sink.attempts[0]]  # the identical events
    assert store.get_meta("watermark") == NOW.isoformat()


def test_a_window_splunk_keeps_refusing_is_sent_again_as_it_was(store, world, tz):
    """While Splunk refuses, a tick only tries the held window again. Generating it again would send the same
    activity twice, or renumber it so a computer's event record numbers skip, as if its log had been cleared."""
    store.set_meta("watermark", (NOW - timedelta(seconds=10)).isoformat())
    records = RecordCounter()
    sink = FakeSink(failures=[0, 0])
    loop = make_loop(store, tz, sink, baseline=real_engine(world, tz, records), records=records)
    assert [loop.tick(), loop.tick()] == [0, 0]
    assert loop.tick() > 0
    assert len(sink.attempts) == 3 and all([e.raw for e in a] == [e.raw for e in sink.attempts[0]] for a in sink.attempts)
    assert store.get_meta("watermark") == NOW.isoformat()


def test_partial_delivery_resends_only_the_rest(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(minutes=3)).isoformat())
    sink = FakeSink(failures=[2])
    loop = make_loop(store, tz, sink)
    loop.tick()
    assert store.ledger_used("2026-12-09") == 200  # what reached Splunk counts against the license at once
    loop.tick()
    assert sink.attempts[1] == sink.attempts[0][2:]
    assert sorted(sink.times()) == [NOW - timedelta(minutes=m) for m in (3, 2, 1)]
    assert store.ledger_used("2026-12-09") == 300


def test_record_counters_persist_between_loops(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(minutes=1)).isoformat())
    first, second = FakeSink(), FakeSink()
    records = RecordCounter()
    make_loop(store, tz, first, baseline=real_engine(world, tz, records), records=records).tick()
    assert json.loads(store.get_meta("record_counters"))
    fresh = RecordCounter()  # a restart: the new loop picks the numbering up where the last one left it
    clock = Clock(NOW + timedelta(minutes=1))
    make_loop(store, tz, second, baseline=real_engine(world, tz, fresh), clock=clock, records=fresh).tick()

    def numbers(sink):
        found = defaultdict(list)
        for e in (e for batch in sink.sent for e in batch if e.sourcetype == "XmlWinEventLog"):
            f = parse_fields(e)
            found[(e.host, f["Channel"])].append(int(f["EventRecordID"]))
        return found
    before, after = numbers(first), numbers(second)
    shared = set(before) & set(after)
    assert len(shared) > 3
    assert all(min(after[k]) == max(before[k]) + 1 for k in shared)


def test_density_follows_allowance(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(seconds=10)).isoformat())
    baseline = StubBaseline()
    make_loop(store, tz, FakeSink(), baseline=baseline).tick()
    assert baseline.densities == [1.0]  # a fresh day can afford everything
    store.ledger_add("2026-12-09", int(0.9 * BUDGET) - store.ledger_used("2026-12-09"))
    clock = Clock(NOW + timedelta(seconds=10))
    make_loop(store, tz, FakeSink(), baseline=baseline, clock=clock).tick()
    assert baseline.densities[-1] < 0.5


def test_expected_volume_is_learned(store, world, tz):
    assert store.get_meta("bytes_per_weight") is None
    make_loop(store, tz, FakeSink()).startup()  # a day of a tiny stub baseline
    assert float(store.get_meta("bytes_per_weight")) < DEFAULT_BYTES_PER_WEIGHT / 100


def test_run_forever_stops_when_asked(store, world, tz):
    sink = FakeSink()
    loop = make_loop(store, tz, sink)
    stop = threading.Event()
    worker = threading.Thread(target=loop.run_forever, args=(stop,))
    worker.start()
    deadline = datetime.now() + timedelta(seconds=10)
    while not sink.sent and datetime.now() < deadline:
        stop.wait(0.05)
    stop.set()
    worker.join(timeout=5)
    assert sink.sent and not worker.is_alive()


class LogonIncident(NullIncidents):
    """An attacker's network logon on MFG-DC01, rendered with a private counter, as the incident runner does."""

    def __init__(self, world, tz, at):
        self.ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(1))
        self.at, self.reported = at, []
        self.person = next(p for p in world.all_people() if p.client == "mfg" and p.workstation)

    def due(self, window):
        if not window.start <= self.at < window.end:
            return []
        dc, ws = self.ctx.world.host("MFG-DC01"), self.ctx.world.host(self.person.workstation)
        group = network_logon(self.ctx, self.person.sam, "IRONVALE", dc, self.at, ws.ip, ws.name, "Kerberos")
        return [EventGroup(group.events, essential=True)]

    def sent(self, groups):
        self.reported.append(groups)


def dc_security(sink):
    found = []
    for e in (e for batch in sink.sent for e in batch if e.host == "MFG-DC01" and e.sourcetype == "XmlWinEventLog"):
        f = parse_fields(e)
        if f["Channel"] == "Security":
            found.append((e.time, int(f["EventRecordID"]), e.raw))
    return sorted(found)


def test_incident_events_join_the_record_sequence(store, world, tz):
    store.set_meta("watermark", (NOW - timedelta(minutes=2)).isoformat())
    records, clock = RecordCounter(), Clock(NOW - timedelta(minutes=1))
    incidents = LogonIncident(world, tz, NOW - timedelta(seconds=57))
    sink = FakeSink(failures=[None, 0])
    loop = make_loop(store, tz, sink, baseline=real_engine(world, tz, records), clock=clock, incidents=incidents,
                     records=records)
    loop.tick()
    clock.now = NOW
    loop.tick()  # the window with the logon: Splunk refuses it once
    assert incidents.reported == [[]]  # the first window had no stage; the logon waits until Splunk has it
    loop.tick()
    numbers = [n for _, n, _ in dc_security(sink)]
    assert len(numbers) > 10 and numbers == list(range(numbers[0], numbers[0] + len(numbers)))  # by time, no gaps
    empty, reported = incidents.reported
    sent_raws = {raw for _, _, raw in dc_security(sink)}
    assert all(e.raw in sent_raws for g in reported for e in g.events if e.host == "MFG-DC01")  # as Splunk has them
    assert any("4769" in e.raw for g in reported for e in g.events)


def test_clock_set_back_far_resumes_from_now(store, world, tz):
    store.set_meta("watermark", (NOW + timedelta(hours=2)).isoformat())  # the clock was two hours fast, now fixed
    sink, clock = FakeSink(), Clock(NOW)
    loop = make_loop(store, tz, sink, clock=clock)
    loop.tick()
    clock.now = NOW + timedelta(minutes=2)
    loop.tick()
    assert sorted(sink.times()) == [NOW + timedelta(minutes=m) for m in (0, 1)]


def test_clock_set_back_a_little_waits(store, world, tz):
    store.set_meta("watermark", (NOW + timedelta(minutes=2)).isoformat())
    sink = FakeSink()
    make_loop(store, tz, sink).tick()
    assert sink.sent == [] and store.get_meta("watermark") == (NOW + timedelta(minutes=2)).isoformat()


def test_live_ticks_report_each_hour(store, world, tz, caplog):
    hour = datetime(2026, 12, 9, 17, 0, tzinfo=UTC)
    store.set_meta("watermark", (hour - timedelta(minutes=2)).isoformat())
    clock = Clock(hour - timedelta(minutes=1))
    loop = make_loop(store, tz, FakeSink(), clock=clock)
    with caplog.at_level(logging.INFO, logger="siemsim.generator.loop"):
        loop.tick()
        assert not caplog.records
        clock.now = hour + timedelta(minutes=1)
        loop.tick()  # crosses 17:00
        clock.now = hour + timedelta(minutes=2)
        loop.tick()
    (line,) = [r.getMessage() for r in caplog.records]  # once an hour, not once a tick
    assert "MB sent" in line and "used today" in line


def test_stop_during_backfill_ends_after_the_current_chunk(store, world, tz):
    # docker stop gives ten seconds before it kills the process; a 24-hour backfill takes longer than that
    stop = threading.Event()

    class StoppingBaseline(StubBaseline):
        def generate(self, window, density=1.0):
            if len(self.densities) == 2:
                stop.set()  # docker stop arrives while the third chunk is being made
            return super().generate(window, density)
    baseline = StoppingBaseline()
    worker = threading.Thread(target=make_loop(store, tz, FakeSink(), baseline=baseline).run_forever, args=(stop,))
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive() and len(baseline.densities) == 3
    assert store.get_meta("watermark") == (NOW - MAX_BACKFILL + timedelta(minutes=45)).isoformat()  # kept its place
