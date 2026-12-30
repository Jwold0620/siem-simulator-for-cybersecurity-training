"""The alert rate on baseline activity alone, lookalikes included and no incidents (spec 7.5).

This sends about 250 MB, half the Free license's day. Run it at most once a day per Splunk instance, or reset Splunk
first with `docker compose down -v`.
"""
import time
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from datetime import time as day_time
from pathlib import Path

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.activity.engine import BaselineEngine
from siemsim.db import Store
from siemsim.detections.runner import DetectionRunner
from siemsim.formats.records import RecordCounter
from siemsim.generator.budget import BudgetGovernor
from siemsim.generator.loop import GeneratorLoop, NullIncidents
from siemsim.grading.matching import IncidentMatcher

DETECTIONS = Path(__file__).resolve().parents[2] / "detections"
COUNT = "| tstats count where index IN (wineventlog, sysmon, firewall, o365)"


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class CountingSink:
    """Passes events on to Splunk and counts them, to know when Splunk has indexed them all."""

    def __init__(self, sink):
        self.sink, self.events = sink, 0

    def wait_ready(self, timeout_s):
        return self.sink.wait_ready(timeout_s)

    def send(self, events):
        accepted = self.sink.send(events)
        self.events += len(events)
        return accepted


def last_thursday(today: date) -> date:
    return today - timedelta(days=(today.weekday() - 3) % 7 or 7)


def held(search, start, end) -> int:
    rows = search.export(COUNT, start.timestamp(), end.timestamp())
    return int(rows[0]["count"]) if rows else 0


def test_last_thursday_is_the_one_before_today():
    assert [last_thursday(date(2026, 12, d)) for d in (23, 24, 25, 31)] == [date(2026, 12, 17), date(2026, 12, 17),
                                                                            date(2026, 12, 24), date(2026, 12, 24)]


@pytest.mark.splunk
@pytest.mark.calibration
def test_baseline_alert_rate(hec, search, tmp_path, world, tz):
    """A first start on the latest past Thursday: 24 hours of backfill ending at 09:00, then live to 11:00, with the
    rules checked every 5 minutes from 09:00 to 11:00. Lookalikes alone give 1 to 4 alerts an hour; incidents add
    the rest of the 4 to 6 an hour a shift aims for."""
    day = last_thursday(datetime.now(tz).date())
    start = datetime.combine(day, day_time(9), tz).astimezone(UTC)
    first, end = start - timedelta(hours=24), start + timedelta(hours=2)
    assert held(search, first, end) == 0, f"Splunk already has events from {day}: reset it first (docker compose down -v)"
    store = Store(tmp_path / "sim.db")
    store.migrate()
    records, clock, sink = RecordCounter(), Clock(start), CountingSink(hec)
    loop = GeneratorLoop(store=store, sink=sink, governor=BudgetGovernor(400_000_000, store, tz),
                         baseline=BaselineEngine(world, tz, records, ProcessTable(world.seed), seed=7),
                         incidents=NullIncidents(), records=records, clock=clock, tick_seconds=60)
    loop.startup()
    while clock.now < end:
        clock.now += timedelta(minutes=1)
        loop.tick()
    deadline = time.monotonic() + 900
    while (indexed := held(search, first, end)) < sink.events:
        assert time.monotonic() < deadline, f"Splunk indexed {indexed} of {sink.events} events"
        time.sleep(10)
    checks = Clock(start)
    runner = DetectionRunner(DETECTIONS, search, store, IncidentMatcher(store, world), "http://localhost:8000",
                             clock=checks)
    while checks.now <= end:
        runner.run_due()
        checks.now += timedelta(minutes=5)
    assert runner.errors == [] and [r for r in store.last_rule_runs().values() if not r.ok] == []
    alerts = store.alerts()
    assert 2 <= len(alerts) <= 8, (f"{len(alerts)} alerts in two hours: {dict(Counter(a.rule_id for a in alerts))}; "
                                   f"{[(a.rule_id, a.entities) for a in alerts]}")
