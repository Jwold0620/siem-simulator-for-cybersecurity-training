from datetime import UTC, date, datetime, timedelta

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.activity.engine import BaselineEngine
from siemsim.formats.event import raw_bytes
from siemsim.formats.records import RecordCounter
from siemsim.timeutil import TimeWindow

THU = date(2026, 12, 10)


@pytest.mark.slow
def test_weekday_volume_near_budget(world, tz):
    """A whole Thursday at density 1.0, generated an hour at a time, comes close to the daily budget without
    needing the governor to thin it."""
    engine = BaselineEngine(world, tz, RecordCounter(), ProcessTable(world.seed), seed=7)
    start = datetime(THU.year, THU.month, THU.day, tzinfo=tz).astimezone(UTC)
    total = sum(raw_bytes(engine.generate(TimeWindow(start + timedelta(hours=h), start + timedelta(hours=h + 1))))
                for h in range(24))
    assert 300_000_000 <= total <= 420_000_000
