from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from siemsim.timeutil import TimeWindow, utcnow


def test_window_is_utc_and_half_open():
    chicago = datetime(2026, 12, 9, 10, 0, tzinfo=ZoneInfo("America/Chicago"))
    window = TimeWindow(chicago, chicago + timedelta(hours=1))
    assert window.start == datetime(2026, 12, 9, 16, 0, tzinfo=timezone.utc) and window.start.tzinfo is timezone.utc
    assert window.start in window and window.end not in window and window.duration == timedelta(hours=1)
    assert window == TimeWindow(window.start, window.end)


def test_window_rejects_naive_and_backwards_times():
    with pytest.raises(ValueError):
        TimeWindow(datetime(2026, 12, 9, 10), datetime(2026, 12, 9, 11))
    now = utcnow()
    assert now.tzinfo is not None
    with pytest.raises(ValueError):
        TimeWindow(now, now - timedelta(seconds=1))
