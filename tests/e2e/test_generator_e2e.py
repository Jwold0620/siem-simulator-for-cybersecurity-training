import time
from datetime import UTC, datetime, timedelta

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.activity.engine import BaselineEngine
from siemsim.db import Store
from siemsim.formats.records import RecordCounter
from siemsim.generator.budget import BudgetGovernor
from siemsim.generator.loop import GeneratorLoop, NullIncidents

INDEXES = ("wineventlog", "sysmon", "firewall", "o365")


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.mark.splunk
def test_five_minutes_reach_all_indexes(hec, search, tmp_path, world, tz):
    """Thirty ten-second ticks over Wednesday 10:00-10:05 in Chicago land in all four indexes."""
    store = Store(tmp_path / "sim.db")
    store.migrate()
    start = datetime(2026, 12, 16, 10, 0, tzinfo=tz).astimezone(UTC)
    store.set_meta("watermark", start.isoformat())
    records, clock = RecordCounter(), Clock(start)
    loop = GeneratorLoop(store=store, sink=hec, governor=BudgetGovernor(400_000_000, store, tz),
                         baseline=BaselineEngine(world, tz, records, ProcessTable(world.seed), seed=7),
                         incidents=NullIncidents(), records=records, clock=clock)
    sent = 0
    for _ in range(30):
        clock.now += timedelta(seconds=10)
        sent += loop.tick()
    end = start + timedelta(minutes=5)
    assert sent > 0 and store.get_meta("watermark") == end.isoformat()
    spl = f"| tstats count where index IN ({','.join(INDEXES)}) by index"
    deadline, counts = time.monotonic() + 120, {}
    while time.monotonic() < deadline:
        counts = {r["index"]: int(r["count"]) for r in search.export(spl, start.timestamp(), end.timestamp())}
        if all(counts.get(i, 0) > 0 for i in INDEXES):
            break
        time.sleep(3)
    assert all(counts.get(i, 0) > 0 for i in INDEXES), counts
    store.close()
