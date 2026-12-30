from datetime import UTC, date, datetime, timedelta

from siemsim.activity.rhythm import curve_integral, day_plan, trip, workday_weight

WED, SAT = date(2026, 12, 9), date(2026, 12, 12)


def at(tz, day, hour, minute=0):
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz)


def test_workday_weight_shape(tz):
    assert workday_weight(at(tz, WED, 10, 30)) >= 0.9
    assert workday_weight(at(tz, WED, 12, 30)) < 0.9
    assert workday_weight(at(tz, WED, 3)) <= 0.06
    assert workday_weight(at(tz, SAT, 10, 30)) <= 0.2
    assert all(0 <= workday_weight(at(tz, day, h, m)) <= 1 for day in (WED, SAT) for h in range(24) for m in (0, 30))
    assert workday_weight(at(tz, WED, 9)) < workday_weight(at(tz, WED, 10, 30)) > workday_weight(at(tz, WED, 18))


def test_curve_integral_sums_minutes(tz):
    start = at(tz, WED, 10).astimezone(UTC)
    hour = curve_integral(start, start + timedelta(hours=1), tz)
    assert abs(hour - sum(workday_weight((start + timedelta(minutes=m)).astimezone(tz)) for m in range(60))) < 1e-9
    middle = start + timedelta(minutes=17, seconds=30)
    assert abs(hour - curve_integral(start, middle, tz) - curve_integral(middle, start + timedelta(hours=1), tz)) < 1e-9
    night = at(tz, WED, 2).astimezone(UTC)
    assert curve_integral(night, night + timedelta(hours=1), tz) < 0.1 * hour


def test_day_plan_deterministic_and_varied(world, tz):
    mfg = [p for p in world.client("mfg").people if p.role != "service" and p.employed_on(WED)]
    plans = [day_plan(world.seed, p, WED, tz) for p in mfg]
    assert plans == [day_plan(world.seed, p, WED, tz) for p in mfg]
    arrivals = [plan.arrive for plan in plans if plan.arrive]
    assert max(arrivals) - min(arrivals) >= timedelta(minutes=60)
    for plan in plans:
        if plan.arrive:
            assert plan.arrive < plan.lunch[0] < plan.lunch[1] < plan.leave and 0 <= plan.mistypes <= 3
            assert plan.arrive.tzinfo is not None and plan.leave.astimezone(tz).date() == WED


def test_weekend_mostly_absent(world, tz):
    staff = [p for p in world.all_people() if p.role == "staff"]
    absent = sum(day_plan(world.seed, p, SAT, tz).arrive is None for p in staff)
    assert absent >= 0.85 * len(staff)


def test_weekday_absence_and_travel_rates(world, tz):
    people = [p for p in world.all_people() if p.role not in ("service", "volunteer")]
    days = [date(2026, 12, 7) + timedelta(days=d) for d in range(28) if (date(2026, 12, 7) + timedelta(days=d)).weekday() < 5]
    plans = [(p, day_plan(world.seed, p, d, tz)) for p in people for d in days if p.employed_on(d)]
    absent = sum(plan.arrive is None for _, plan in plans) / len(plans)
    assert 0.015 <= absent <= 0.05
    # Travel is for people who work at a computer; it comes in trips of consecutive weekdays.
    office = [(p, plan) for p, plan in plans if p.workstation]
    travel = [(p, plan) for p, plan in office if plan.travel_country]
    assert 0.003 * len(office) <= len(travel) <= 0.008 * len(office)
    assert all(plan.travel_country != p.home_country and plan.arrive for p, plan in travel)
    assert not any(plan.travel_country for p, plan in plans if not p.workstation)
    trips = {}
    for p, plan in travel:
        trips.setdefault(p.id, set()).add(plan.travel_country)
    assert sum(len(c) == 1 for c in trips.values()) >= 0.8 * len(trips)


def test_no_plan_outside_employment(world, tz):
    hire = next(p for p in world.all_people() if p.hired and p.hired.weekday() < 4)
    assert day_plan(world.seed, hire, hire.hired - timedelta(days=1), tz).arrive is None
    leaver = next(p for p in world.all_people() if p.leaves)
    assert day_plan(world.seed, leaver, leaver.leaves, tz).arrive is None
    service = next(p for p in world.client("mfg").people if p.role == "service")
    assert day_plan(world.seed, service, WED, tz).arrive is None


def test_lunch_is_not_work_time(world, tz):
    plan = next(plan for p in world.client("mfg").people if p.workstation
                for plan in [day_plan(world.seed, p, WED, tz)] if plan.lunch)
    start, end = plan.lunch
    assert plan.at_work(plan.arrive) and plan.at_work(start - timedelta(seconds=1)) and plan.at_work(end)
    assert not plan.at_work(start) and not plan.at_work(start + (end - start) / 2)
    assert not plan.at_work(plan.arrive - timedelta(seconds=1)) and not plan.at_work(plan.leave)


def test_trips_run_over_consecutive_weekdays(world):
    """A trip is planned for a week, so nearly every day away sits next to another day of the same trip."""
    days = [WED + timedelta(days=i) for i in range(120)]
    away = {(p.id, d): country for p in world.all_people() for d in days if (country := trip(world.seed, p, d))}
    joined = sum(any(away.get((pid, d + timedelta(days=k))) == country for k in (-1, 1))
                 for (pid, d), country in away.items())
    assert len(away) >= 50 and joined >= 0.8 * len(away)


def test_shared_accounts_have_no_workday(world, tz):
    (shared,) = [p for p in world.client("nonprofit").people if p.role == "shared"]
    assert all(day_plan(world.seed, shared, date(2026, 12, 7) + timedelta(days=i), tz).arrive is None for i in range(7))
