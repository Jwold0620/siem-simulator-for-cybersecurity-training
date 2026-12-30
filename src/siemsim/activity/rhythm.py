"""The world's workday: how busy each minute is, and each person's plan for the day."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from functools import lru_cache
from random import Random
from zoneinfo import ZoneInfo

from siemsim.world.model import Person

# How busy the world is, by local hour: (hour, weight) knots, linear between them.
WEEKDAY_CURVE = ((0, 0.04), (5, 0.04), (6, 0.12), (7, 0.35), (8, 0.75), (9, 0.97), (11.5, 1.0), (12, 0.82),
                 (12.5, 0.72), (13, 0.85), (13.5, 0.96), (16, 0.93), (17, 0.65), (18, 0.35), (19, 0.2),
                 (21, 0.08), (24, 0.04))
WEEKEND_CURVE = ((0, 0.03), (8, 0.05), (10, 0.15), (14, 0.15), (17, 0.08), (24, 0.03))
_HOURS = {curve: [hour for hour, _ in curve] for curve in (WEEKDAY_CURVE, WEEKEND_CURVE)}

ACCOUNT_ROLES = frozenset({"service", "shared"})  # accounts no one person works as
WEEKDAY_ABSENCE = 0.03                     # sick days and leave
WEEKEND_SHIFTS = {"Production": 0.12, "Warehouse": 0.10, "Maintenance": 0.15}  # Saturday overtime
WEEKEND_CATCH_UP = 0.03                    # anyone else coming in on a Saturday for a few hours
SUNDAY_FACTOR = 0.4
VOLUNTEER_DAYS = (0.35, 0.15)              # chance a volunteer comes in on a weekday, on a weekend day
MISTYPE_WEIGHTS = (86, 10, 3, 1)           # 0, 1, 2 or 3 failed attempts before the morning logon
TRIP_WEEK_CHANCE = 0.01                    # weeks with a trip, for people who work at a computer
TRIP_DESTINATIONS = {"CA": 22, "MX": 18, "US": 20, "GB": 14, "DE": 12, "FR": 9, "IN": 7, "NL": 6, "CN": 5, "BR": 4,
                     "VN": 3}


def workday_weight(local: datetime) -> float:
    """How busy the world is at a local wall-clock time, 0-1: full mid-morning, a lunch dip, quiet nights and
    weekends. Read from the datetime's own wall clock, so pass it in the world's time zone."""
    curve = WEEKEND_CURVE if local.weekday() >= 5 else WEEKDAY_CURVE
    hour = local.hour + local.minute / 60 + local.second / 3600 + local.microsecond / 3_600_000_000
    i = bisect_right(_HOURS[curve], hour) - 1
    (h0, w0), (h1, w1) = curve[i], curve[i + 1]
    return w0 + (w1 - w0) * (hour - h0) / (h1 - h0)


def curve_integral(start: datetime, end: datetime, tz: ZoneInfo) -> float:
    """The workday weight summed over each minute from start to end (weight-minutes). A partial minute counts in
    proportion, so the integrals of adjoining windows add up to the integral of their union."""
    total = 0.0
    minute = start.astimezone(timezone.utc).replace(second=0, microsecond=0)
    while minute < end:
        following = minute + timedelta(minutes=1)
        overlap = (min(following, end) - max(minute, start)).total_seconds() / 60
        total += overlap * workday_weight(minute.astimezone(tz))
        minute = following
    return total


@dataclass(frozen=True)
class DayPlan:
    """One person's day: when they arrive and leave (UTC), lunch, the country they are travelling in, and how
    many times they mistype their password at the morning logon. `arrive` is None on a day off."""
    arrive: datetime | None
    leave: datetime | None
    lunch: tuple[datetime, datetime] | None
    travel_country: str | None
    mistypes: int

    def at_work(self, moment: datetime) -> bool:
        if self.arrive is None or not self.arrive <= moment < self.leave:
            return False
        return self.lunch is None or not self.lunch[0] <= moment < self.lunch[1]


DAY_OFF = DayPlan(None, None, None, None, 0)


def _local(day: date, hour: float, tz: ZoneInfo) -> datetime:
    wall = datetime.combine(day, time(), tzinfo=tz) + timedelta(seconds=round(hour * 3600, 3))
    return wall.astimezone(timezone.utc)


def trip(seed: int, person: Person, day: date) -> str | None:
    """The country a person is working from on a trip that weekday, or None. Trips are planned a week at a time,
    so they run over consecutive weekdays to one destination."""
    if not person.workstation or person.role in ("service", "volunteer") or day.weekday() >= 5:
        return None
    year, week, _ = day.isocalendar()
    rng = Random(f"{seed}:{person.id}:trip:{year}-W{week}")
    if rng.random() >= TRIP_WEEK_CHANCE:
        return None
    first, length = rng.randint(0, 4), rng.randint(2, 5)
    if not first <= day.weekday() < first + length:
        return None
    places = [c for c in TRIP_DESTINATIONS if c != person.home_country]
    return rng.choices(places, weights=[TRIP_DESTINATIONS[c] for c in places])[0]


@lru_cache(maxsize=65_536)
def day_plan(seed: int, person: Person, day: date, tz: ZoneInfo) -> DayPlan:
    """A person's plan for a local day, the same every time it is asked for."""
    if person.role in ACCOUNT_ROLES or not person.employed_on(day):
        return DAY_OFF
    rng = Random(f"{seed}:{person.id}:{day}")
    weekday = day.weekday()
    shift_worker = person.department in WEEKEND_SHIFTS and not person.workstation
    if person.role == "volunteer":
        chance = VOLUNTEER_DAYS[weekday >= 5]
    elif weekday >= 5:
        chance = (WEEKEND_SHIFTS[person.department] if shift_worker else WEEKEND_CATCH_UP)
        chance *= SUNDAY_FACTOR if weekday == 6 else 1
    else:
        chance = 1 - WEEKDAY_ABSENCE
    if rng.random() >= chance:
        return DAY_OFF
    start = person.start_hour + max(-0.6, min(0.6, rng.gauss(0, 0.2)))
    end = person.end_hour + max(-0.75, min(1.0, rng.gauss(0.1, 0.3)))
    if weekday >= 5 and not shift_worker and person.role != "volunteer":
        end = start + rng.uniform(2, 5)
    end = min(end, 23.9)
    lunch = None
    if end - start >= 3:
        lunch_start = start + (end - start) * rng.uniform(0.42, 0.55)
        lunch_end = lunch_start + min(rng.uniform(0.5, 1.0), (end - start) * 0.15)
        lunch = (_local(day, lunch_start, tz), _local(day, lunch_end, tz))
    mistypes = rng.choices(range(len(MISTYPE_WEIGHTS)), weights=MISTYPE_WEIGHTS)[0]
    return DayPlan(_local(day, start, tz), _local(day, end, tz), lunch, trip(seed, person, day), mistypes)
