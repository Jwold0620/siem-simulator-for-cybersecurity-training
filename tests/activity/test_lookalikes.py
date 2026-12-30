"""Deliberate lookalikes: activity that looks like an attack and isn't."""
from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from random import Random

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity.it_ops import it_activity
from siemsim.activity.lookalikes import lookalike_activity
from siemsim.activity.people import lockout_victim, people_activity
from siemsim.activity.rhythm import day_plan
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields, validate
from siemsim.timeutil import TimeWindow

WEEK = [date(2026, 12, 7) + timedelta(days=i) for i in range(7)]  # Monday to Sunday
WED = date(2026, 12, 9)


def local(tz, day, hours):
    return (datetime.combine(day, time(), tzinfo=tz) + timedelta(hours=hours)).astimezone(UTC)


def window(tz, day, start, end):
    return TimeWindow(local(tz, day, start), local(tz, day, end))


def flat(groups):
    return [e for g in groups for e in g.events]


def run(ctx, w):
    return flat(lookalike_activity(ctx, w))


def windows(evts, index=None, event_id=None):
    out = []
    for e in evts:
        if e.sourcetype == "XmlWinEventLog" and (index is None or e.index == index):
            f = parse_fields(e)
            if event_id is None or f["EventID"] == str(event_id):
                out.append((e, f))
    return out


def signins(evts):
    return [(e, parse_fields(e)) for e in evts if e.sourcetype == "azure:monitor:aad"]


def failure_runs(evts):
    """((source, account), failures) for every run of ten or more failed logons or sign-ins that ends in a success."""
    attempts = defaultdict(list)
    for e, f in windows(evts, event_id=4625) + windows(evts, event_id=4624):
        if f["LogonType"] == "3":
            attempts[("windows", f["TargetUserName"].lower())].append((e.time, f["EventID"] == "4624"))
    for e, f in signins(evts):
        attempts[("entra", f["properties.userPrincipalName"].lower())].append(
            (e.time, f["properties.status.errorCode"] == "0"))
    runs = []
    for account, tries in attempts.items():
        streak = 0
        for _, ok in sorted(tries):
            if ok and streak >= 10:
                runs.append((account, streak))
            streak = 0 if ok else streak + 1
    return runs


def encoded_by_hand(evts):
    return [(e, f) for e, f in windows(evts, "sysmon", 1)
            if "-EncodedCommand" in f["CommandLine"] and f["User"].rsplit("\\", 1)[-1].startswith("rmit-")]


def test_lookalikes_week(ctx, world, tz):
    evts = [e for day in WEEK for e in run(ctx, window(tz, day, 0, 24))]
    runs = failure_runs(evts)
    assert runs  # a device keeps trying an old saved password, then the person fixes it
    assert windows(evts, event_id=4697)  # software deployments install services
    assert encoded_by_hand(evts)  # a technician pastes an encoded command from a runbook
    rmm = windows(flat(it_activity(ctx, window(tz, WEEK[0], 9, 10))), "sysmon", 1)
    assert any(f["ParentImage"].endswith("NinjaRMMAgent.exe") and "-EncodedCommand" in f["CommandLine"] for _, f in rmm)
    mfg = world.client("mfg")
    travellers = [(p, day) for day in WEEK[:5] for p in mfg.people
                  if p.workstation and day_plan(world.seed, p, day, tz).travel_country]
    person, day = travellers[0]
    plan = day_plan(world.seed, person, day, tz)
    abroad = signins(flat(people_activity(ctx, mfg, TimeWindow(plan.arrive - timedelta(minutes=1),
                                                                plan.arrive + timedelta(minutes=10)))))
    assert any(f["properties.userPrincipalName"] == person.upn
               and f["properties.location.countryOrRegion"] != person.home_country for _, f in abroad)
    victim = lockout_victim(world.seed, mfg, WED, tz)
    morning = day_plan(world.seed, victim, WED, tz)
    story = flat(people_activity(ctx, mfg, TimeWindow(morning.arrive - timedelta(minutes=2),
                                                      morning.arrive + timedelta(minutes=40))))
    (lockout,) = [e for e, f in windows(story, event_id=4740) if f["TargetUserName"] == victim.sam]
    assert any(e.time > lockout.time and f["TargetUserName"] == victim.sam for e, f in windows(story, event_id=4724))


def test_each_weekday_brings_enough_lookalikes_to_keep_the_queue_busy(ctx, world, tz):
    """Sized against the rules (tests/e2e/test_alert_rate.py) for some 1,600 people and 580 computers: lookalikes
    alone raise 1 to 4 alerts an hour in office hours."""
    for day in [d + timedelta(weeks=n) for n in range(4) for d in WEEK[:5]]:
        evts = run(ctx, window(tz, day, 0, 24))
        assert 5 <= len(failure_runs(evts)) <= 9  # devices and phones trying an old saved password
        assert 7 <= len(windows(evts, event_id=4697)) <= 11  # deployments that install a service
        assert 3 <= len({f["ProcessGuid"] for _, f in encoded_by_hand(evts)}) <= 5  # commands pasted from a runbook


def test_each_technician_visit_has_its_own_vpn_address(ctx, world, tz):
    """IT's visits and the commands pasted from a runbook share the firewall's eleven-address SSL VPN pool."""
    for day in WEEK[:5]:
        w = window(tz, day, 0, 24)
        ups = [f for e in flat(it_activity(ctx, w)) + run(ctx, w) if e.sourcetype == "fortigate_event"
               for f in [parse_fields(e)] if f.get("action") == "tunnel-up" and f["user"].startswith("rmit-")]
        addresses = [(f["devname"], f["tunnelip"]) for f in ups]
        assert len(ups) >= 6 and len(addresses) == len(set(addresses))


def test_lookalikes_are_essential_and_valid(ctx, world, tz):
    w = window(tz, WED, 0, 24)
    groups = lookalike_activity(ctx, w)
    evts = flat(groups)
    assert groups and all(g.essential and g.events for g in groups)
    assert all(w.start <= e.time < w.end for e in evts)
    assert [validate(e) for e in evts if validate(e)] == []
    assert [g.events[0].time for g in groups] == sorted(g.events[0].time for g in groups)


def test_stale_passwords_fail_without_locking_the_account(ctx, world, tz):
    evts = [e for day in WEEK[:5] for e in run(ctx, window(tz, day, 0, 24))]
    runs = failure_runs(evts)
    assert len(runs) >= 5  # about two a day
    assert not windows(evts, event_id=4740)  # an old password doesn't count towards lockout
    assert {source for (source, _), _ in runs} == {"windows", "entra"}  # file shares on site, phones in the cloud
    failed = [f for _, f in signins(evts) if f["properties.status.errorCode"] != "0"]
    assert {(f["properties.status.errorCode"], f["properties.isInteractive"]) for f in failed} == {("50173", "false")}


def test_shared_account_signs_in_from_several_states(ctx, world, tz):
    npo = world.client("nonprofit")
    (shared,) = [p for p in npo.people if p.role == "shared"]
    places, cities = set(), set()
    for day in WEEK:
        mine = [f for _, f in signins(run(ctx, window(tz, day, 0, 24)))
                if f["properties.userPrincipalName"] == shared.upn]
        assert len({f["properties.location.city"] for f in mine}) >= 2, day
        assert all(f["properties.location.countryOrRegion"] == "US" and f["properties.status.errorCode"] == "0"
                   and f["properties.authenticationRequirement"] == "singleFactorAuthentication" for f in mine)
        places |= {f["properties.ipAddress"] for f in mine}
        cities |= {f["properties.location.city"] for f in mine}
    assert len(places) <= 8  # the same remote volunteers, week after week
    assert len(cities) == len(places)  # each from home, in a city of their own


def test_lookalikes_are_the_same_however_time_is_cut(world, tz):
    probe = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(0))
    first = min(e.time for e, _ in encoded_by_hand(run(probe, window(tz, WED, 0, 24))))
    start = datetime.fromtimestamp((first - timedelta(minutes=20)).timestamp() // 10 * 10, tz=UTC)
    whole = TimeWindow(start, start + timedelta(minutes=40))

    def cut(windows_):
        records, procs, out = RecordCounter(), ProcessTable(world.seed), []
        for w in windows_:
            evts = run(ActionContext(world, tz, records, procs, Random(w.start.isoformat())), w)
            assert all(w.start <= e.time < w.end for e in evts)
            out += evts
        return sorted(out, key=lambda e: (e.time, e.raw))

    ticks = [TimeWindow(whole.start + timedelta(seconds=s), whole.start + timedelta(seconds=s + 10))
             for s in range(0, 2400, 10)]
    one, many = cut([whole]), cut(ticks)
    assert len(one) > 10 and [e.raw for e in one] == [e.raw for e in many]
