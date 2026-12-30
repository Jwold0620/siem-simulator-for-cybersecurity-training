"""Time windows and the clock. Every window is UTC and half-open: start <= t < end."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

GRID_SECONDS = 10  # the generator cuts windows on this grid; see TimeWindow


def floor_time(moment: datetime, seconds: int = GRID_SECONDS) -> datetime:
    """The moment rounded down to a multiple of `seconds` since the epoch, in UTC."""
    epoch = moment.timestamp()
    return datetime.fromtimestamp(epoch - epoch % seconds, tz=timezone.utc)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class TimeWindow:
    """A stretch of time to generate events for. Windows whose edges fall on the 10-second grid never split a
    group of events (activity plans its moments so a group ends before the next grid line)."""
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("a TimeWindow needs timezone-aware datetimes")
        if self.end < self.start:
            raise ValueError(f"window ends before it starts: {self.start} > {self.end}")
        object.__setattr__(self, "start", self.start.astimezone(timezone.utc))
        object.__setattr__(self, "end", self.end.astimezone(timezone.utc))

    def __contains__(self, moment: datetime) -> bool:
        return self.start <= moment < self.end

    @property
    def duration(self) -> timedelta:
        return self.end - self.start
