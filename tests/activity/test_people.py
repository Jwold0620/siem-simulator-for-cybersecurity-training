from collections import Counter, defaultdict
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from random import Random

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity.people import THIRD_PARTY, lockout_victim, office_country, people_activity, printer_ips
from siemsim.activity.rhythm import day_plan
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields, validate
from siemsim.timeutil import TimeWindow

WED = date(2026, 12, 9)
DOCUMENT_APPS = ("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "Acrobat.exe")  # opened at random through the day


def window(tz, start, end, day=WED):
    def utc(hours):
        return (datetime(day.year, day.month, day.day, tzinfo=tz) + timedelta(hours=hours)).astimezone(UTC)
    return TimeWindow(utc(start), utc(end))


def events(groups):
    return [e for g in groups for e in g.events]


def codes(evts, code):
    return [e for e in evts if e.sourcetype == "XmlWinEventLog" and parse_fields(e)["EventID"] == code]


def test_people_activity_in_window_and_valid(ctx, world, tz):
    w = window(tz, 10, 11)
    groups = people_activity(ctx, world.client("law"), w)
    evts = events(groups)
    assert evts and all(w.start <= e.time < w.end for e in evts)
    assert [validate(e) for e in evts if validate(e)] == []
    assert any(e.sourcetype == "azure:monitor:aad" for e in evts)
    assert codes(evts, "4688") and codes(evts, "1")
    assert {parse_fields(e)["QueryName"] for e in codes(evts, "22")} & set(THIRD_PARTY)  # pages pull in CDNs
    assert all(g.events for g in groups)
    assert [g.events[0].time for g in groups] == sorted(g.events[0].time for g in groups)


def test_morning_logons(ctx, world, tz):
    evts = events(people_activity(ctx, world.client("law"), window(tz, 7.5, 9.5)))
    logons = [e for e in codes(evts, "4624") if parse_fields(e)["LogonType"] in ("2", "11")]
    assert len(logons) >= 30


def test_quiet_at_night(ctx, world, tz):
    law = world.client("law")
    night = len(events(people_activity(ctx, law, window(tz, 2, 3))))
    day = len(events(people_activity(ctx, law, window(tz, 10, 11))))
    assert night <= 0.05 * day


def test_no_activity_outside_employment(ctx, world, tz):
    hire = next(p for p in world.all_people() if p.hired and p.hired > WED and p.client != "msp")
    names = {hire.sam.lower(), hire.upn.lower(), hire.display_name.replace(" ", "").lower()}
    evts = events(people_activity(ctx, world.client(hire.client), window(tz, 7, 17)))
    values = {str(v).rsplit("\\", 1)[-1].lower() for e in evts for field in parse_fields(e).values()
              for v in (field if isinstance(field, list) else [field])}
    assert evts and not names & values


def test_travel_shows_in_signins(ctx, world, tz):
    day, person, plan = next((d, p, plan) for d in (WED + timedelta(days=i) for i in range(60)) if d.weekday() < 5
                             for p in world.all_people() if p.workstation and p.employed_on(d)
                             for plan in [day_plan(world.seed, p, d, tz)] if plan.travel_country)
    w = TimeWindow(plan.arrive - timedelta(minutes=1), plan.arrive + timedelta(minutes=45))
    evts = events(people_activity(ctx, world.client(person.client), w))
    signins = [parse_fields(e) for e in evts if e.sourcetype == "azure:monitor:aad"]
    mine = [s for s in signins if s["properties.userPrincipalName"] == person.upn]
    assert mine and {s["properties.location.countryOrRegion"] for s in mine} == {plan.travel_country}
    assert not any(person.sam == parse_fields(e).get("TargetUserName") for e in codes(evts, "4624"))


def test_mfg_lockout_then_reset_then_logon(ctx, world, tz):
    mfg = world.client("mfg")
    victim = lockout_victim(world.seed, mfg, WED, tz)
    plan = day_plan(world.seed, victim, WED, tz)
    evts = events(people_activity(ctx, mfg, TimeWindow(plan.arrive - timedelta(minutes=2), plan.arrive + timedelta(minutes=40))))
    def about_victim(code):
        return [e for e in codes(evts, code) if parse_fields(e)["TargetUserName"] == victim.sam]
    (lockout,) = about_victim("4740")
    (reset,) = about_victim("4724")
    logon = next(e for e in about_victim("4768") if parse_fields(e)["Status"] == "0x0")
    failures = about_victim("4771")
    wrong = [e for e in about_victim("4625") if parse_fields(e)["SubStatus"] == "0xc000006a"]
    # The lockout is logged once the fifth bad password has been refused, on the DC and on the PC.
    assert len(failures) >= 5 and len(wrong) >= 5 and max(e.time for e in failures + wrong) < lockout.time
    assert any(parse_fields(e)["Status"] == "0x12" for e in about_victim("4768"))  # tried again while locked out
    assert lockout.time < reset.time < logon.time and parse_fields(lockout)["TargetDomainName"] == victim.workstation
    helpdesk = parse_fields(reset)["SubjectUserName"]
    assert helpdesk in {p.sam for p in mfg.people if p.role == "it_admin"}
    assert lockout_victim(world.seed, mfg, WED, tz) == victim and lockout_victim(world.seed, world.client("law"), WED, tz) is None
    pc = world.host(victim.workstation)  # nothing happens on the locked-out PC before the logon but the failures
    early = [e for e in evts if e.time < logon.time and (e.host == pc.name or parse_fields(e).get("srcip") == pc.ip)]
    assert all(parse_fields(e).get("EventID") == "4625" for e in early)


def test_nothing_happens_at_a_desk_during_lunch(ctx, world, tz):
    law = world.client("law")
    evts = events(people_activity(ctx, law, window(tz, 11, 14.5)))
    lunches = 0
    for person in law.people:
        plan = day_plan(world.seed, person, WED, tz)
        if not person.workstation or plan.lunch is None:
            continue
        lunches += 1
        pc = world.host(person.workstation)
        during = [e for e in evts if plan.lunch[0] <= e.time < plan.lunch[1]
                  and (e.host == pc.name or parse_fields(e).get("srcip") == pc.ip)]
        assert not during, (person.sam, plan.lunch, [parse_fields(e).get("EventID") for e in during])
    assert lunches >= 20

def test_activity_covers_the_workday_sources(ctx, world, tz):
    mfg = world.client("mfg")
    evts = events(people_activity(ctx, mfg, window(tz, 10, 10.5)))
    kinds = Counter(e.sourcetype for e in evts)
    assert {"XmlWinEventLog", "fortigate_traffic", "azure:monitor:aad", "o365:management:activity"} <= set(kinds)
    fields = [parse_fields(e) for e in evts if e.sourcetype == "XmlWinEventLog"]
    share = [f for f in fields if f["EventID"] == "4624" and f["LogonType"] == "3" and f["Computer"].startswith("MFG-FS0")
             and f["TargetUserName"] != "svc_print"]
    assert share and all(f["AuthenticationPackageName"] == "Kerberos" for f in share)
    traffic = [parse_fields(e) for e in evts if e.sourcetype == "fortigate_traffic"]
    assert any(t["dstport"] == "443" and t["transip"] == mfg.egress_ip for t in traffic)
    # Copiers scan to email through the firewall, and to a file share with the scanning service account.
    printers = set(printer_ips(mfg))
    assert any(t["srcip"] in printers and t["dstport"] == "587" for t in traffic)
    assert any(f["EventID"] == "4624" and f["TargetUserName"] == "svc_print" and f["IpAddress"] in printers
               and f["AuthenticationPackageName"] == "NTLM" for f in fields)
    audit = [parse_fields(e) for e in evts if e.sourcetype == "o365:management:activity"]
    assert any(a["Operation"].startswith("File") for a in audit)
    silent = {h.name for h in mfg.hosts if not h.logs_endpoint}
    assert not any(e.host in silent for e in evts if e.sourcetype == "XmlWinEventLog")


def test_law_file_server_uses_local_accounts(ctx, world, tz):
    evts = events(people_activity(ctx, world.client("law"), window(tz, 9, 12)))
    share = [parse_fields(e) for e in codes(evts, "4624") if e.host == "LAW-SRV01"]
    assert share and {(f["LogonType"], f["AuthenticationPackageName"], f["TargetDomainName"]) for f in share} == {("3", "NTLM", "LAW-SRV01")}


def test_same_window_same_events(world, tz):
    from siemsim.actions.context import ActionContext, ProcessTable
    from siemsim.formats.records import RecordCounter

    def run():
        ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random("window"))
        return [e.raw for e in events(people_activity(ctx, world.client("dental"), window(tz, 8, 9)))]
    assert run() == run()


def test_printers_are_inside_the_subnet_and_free(world):
    import ipaddress
    for client in world.clients:
        for ip in printer_ips(client):
            assert ipaddress.ip_address(ip) in ipaddress.ip_network(client.subnet) and world.host_by_ip(ip) is None



def signins(evts, app=None):
    found = [parse_fields(e) for e in evts if e.sourcetype == "azure:monitor:aad"]
    return [s for s in found if app is None or s["properties.appDisplayName"] == app]


def test_remote_staff_work_in_the_cloud_from_home(ctx, world, tz):
    person, plan = next((p, plan) for c in world.clients for p in c.people
                        if p.workstation and p.home_country != office_country(c)
                        for plan in [day_plan(world.seed, p, WED, tz)] if plan.arrive and not plan.travel_country)
    evts = events(people_activity(ctx, world.client(person.client),
                                  TimeWindow(plan.arrive - timedelta(minutes=1), plan.arrive + timedelta(hours=1))))
    mine = [s for s in signins(evts) if s["properties.userPrincipalName"] == person.upn]
    assert mine and {s["properties.ipAddress"] for s in mine} == {person.home_ip}
    pc, names = world.host(person.workstation), {person.sam, ctx.windows_name(person)}
    assert not [e for e in evts if e.host == pc.name or parse_fields(e).get("srcip") == pc.ip
                or parse_fields(e).get("TargetUserName") in names]


def test_entra_joined_pcs_check_passwords_with_entra(ctx, world, tz):
    law = world.client("law")
    evts = events(people_activity(ctx, law, window(tz, 7.5, 9.5)))
    windows = signins(evts, "Windows Sign In")
    ok = [s for s in windows if s["properties.status.errorCode"] == "0"]
    failed = [s for s in windows if s["properties.status.errorCode"] == "50126"]
    logons = [f for f in map(parse_fields, codes(evts, "4624")) if f["LogonType"] == "2"]
    assert len(ok) >= 10 and abs(len(ok) - len(logons)) <= 2 and len(failed) == len(codes(evts, "4625"))
    assert {s["properties.ipAddress"] for s in windows} == {law.egress_ip}
    assert {s["properties.clientAppUsed"] for s in windows} == {"Mobile Apps and Desktop clients"}
    assert not signins(events(people_activity(ctx, world.client("mfg"), window(tz, 5.8, 6.1))), "Windows Sign In")


def test_printers_take_free_addresses(world):
    law = world.client("law")
    taken = printer_ips(law)[0]
    crowded = replace(law, hosts=law.hosts + (replace(law.hosts[-1], name="LAW-WS999", ip=taken),))
    assert taken not in printer_ips(crowded) and len(set(printer_ips(crowded))) == len(printer_ips(crowded))


def test_some_staff_check_mail_from_home_in_the_evening(ctx, world, tz):
    mfg = world.client("mfg")
    mail = signins(events(people_activity(ctx, mfg, window(tz, 15, 22.5))), "One Outlook Web")
    office = [p for p in mfg.people if p.workstation and p.home_country == office_country(mfg)
              and (plan := day_plan(world.seed, p, WED, tz)).arrive and not plan.travel_country]
    homes = {p.upn: p.home_ip for p in mfg.people}
    assert 0.02 * len(office) <= len({s["properties.userPrincipalName"] for s in mail}) <= 0.2 * len(office)
    assert all(s["properties.ipAddress"] == homes[s["properties.userPrincipalName"]] for s in mail)
    assert {s["properties.authenticationRequirement"] for s in mail} == {"multiFactorAuthentication"}


def test_desk_activity_follows_the_workday_curve(ctx, world, tz):
    """People at their desks browse less in the evening tail than mid-morning, not just fewer of them."""
    law = world.client("law")
    ips = {world.host(p.workstation).ip for p in law.people if p.workstation}

    def per_person(start, end):
        w = window(tz, start, end)
        middle = w.start + (w.end - w.start) / 2
        present = sum(1 for p in law.people if (plan := day_plan(world.seed, p, WED, tz)).at_work(middle)
                      and middle - plan.arrive > timedelta(minutes=20))
        traffic = [e for e in events(people_activity(ctx, law, w)) if e.sourcetype == "fortigate_traffic"]
        return sum(parse_fields(e)["srcip"] in ips for e in traffic) / present

    assert per_person(10, 10.5) > 1.6 * per_person(17.5, 18)


def test_activity_is_the_same_however_time_is_cut(world, tz):
    """Ten-second ticks give exactly the events of one long window, record numbers included, and sessions keep
    their real lengths, which run past any one tick."""
    def run(windows):
        records, procs, out = RecordCounter(), ProcessTable(world.seed), []
        for w in windows:
            ctx = ActionContext(world, tz, records, procs, Random(w.start.isoformat()))
            evts = events(people_activity(ctx, world.client("law"), w))
            assert all(w.start <= e.time < w.end for e in evts)
            out += evts
        return sorted(out, key=lambda e: (e.time, e.raw))

    whole = window(tz, 8, 8 + 1 / 3)
    ticks = [TimeWindow(whole.start + timedelta(seconds=s), whole.start + timedelta(seconds=s + 10))
             for s in range(0, 1200, 10)]
    one, many = run([whole]), run(ticks)
    assert len(one) > 150 and [e.raw for e in one] == [e.raw for e in many]
    assert max(int(parse_fields(e)["duration"]) for e in many if e.sourcetype == "fortigate_traffic") > 60
    last, numbers = defaultdict(int), defaultdict(list)
    for e in (e for e in many if e.sourcetype == "XmlWinEventLog"):
        f = parse_fields(e)
        assert int(f["EventRecordID"]) > last[(e.host, f["Channel"])]
        last[(e.host, f["Channel"])] = int(f["EventRecordID"])
        numbers[(e.host, f["Channel"])].append(int(f["EventRecordID"]))
    assert all(n == list(range(1, len(n) + 1)) for n in numbers.values())  # no gaps, as nothing was cleared


def test_density_thins_desk_activity_only(world, tz):
    def run(density):
        ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(0))
        return events(people_activity(ctx, world.client("law"), window(tz, 8, 10), density=density))

    def logons(evts):
        return sorted((e.host, e.time) for e in codes(evts, "4624") if parse_fields(e)["LogonType"] == "2")

    full, half = run(1.0), run(0.5)
    assert logons(full) and logons(full) == logons(half)
    assert 0.35 <= sum(len(e.raw) for e in half) / sum(len(e.raw) for e in full) <= 0.75
