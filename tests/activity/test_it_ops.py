"""IT behaves like IT: Patch Tuesday, RMM scripts, backups, the weekly scan, technicians, remote support, hires and
leavers."""
import base64
from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from random import Random

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity.it_ops import RMM_AGENT, it_activity
from siemsim.activity.people import people_activity, workdays
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields, validate
from siemsim.timeutil import TimeWindow

PATCH_TUESDAY, NEXT_TUESDAY = date(2026, 12, 8), date(2026, 12, 15)
WED, THU = date(2026, 12, 9), date(2026, 12, 10)
UPDATERS = ("TiWorker.exe", "MoUsoCoreWorker.exe")


def local(tz, day, hours):
    return (datetime.combine(day, time(), tzinfo=tz) + timedelta(hours=hours)).astimezone(UTC)


def window(tz, day, start, end):
    return TimeWindow(local(tz, day, start), local(tz, day, end))


def run(ctx, w):
    return [e for g in it_activity(ctx, w) for e in g.events]


def windows(evts, index=None, event_id=None):
    """(event, fields) for the Windows events, of one index and event ID if given."""
    out = []
    for e in evts:
        if e.sourcetype == "XmlWinEventLog" and (index is None or e.index == index):
            f = parse_fields(e)
            if event_id is None or f["EventID"] == str(event_id):
                out.append((e, f))
    return out


def of(evts, sourcetype):
    return [(e, parse_fields(e)) for e in evts if e.sourcetype == sourcetype]


def hour(tz, moment):
    t = moment.astimezone(tz)
    return t.hour + t.minute / 60


def decoded(command_line):
    return base64.b64decode(command_line.split("-EncodedCommand ")[1].split()[0]).decode("utf-16-le")


def test_it_activity_is_valid_and_in_window(ctx, world, tz):
    for w in (window(tz, WED, 0, 24), window(tz, PATCH_TUESDAY, 18, 30)):
        groups = it_activity(ctx, w)
        evts = [e for g in groups for e in g.events]
        assert evts and all(w.start <= e.time < w.end for e in evts)
        assert [validate(e) for e in evts if validate(e)] == []
        assert all(g.events for g in groups) and not any(g.essential for g in groups)
        assert [g.events[0].time for g in groups] == sorted(g.events[0].time for g in groups)


def test_patch_tuesday(ctx, world, tz):
    def updates(day):
        evts = run(ctx, window(tz, day, 18, 30))
        starts = [(e, f) for e, f in windows(evts, "sysmon", 1) if f["Image"].rsplit("\\", 1)[-1] in UPDATERS]
        downloads = {f["srcip"] for _, f in of(evts, "fortigate_traffic")
                     if f["dstport"] == "443" and int(f["rcvdbyte"]) > 300 * 2**20}
        return starts, windows(evts, event_id=4697), downloads

    starts, services, downloads = updates(PATCH_TUESDAY)
    later, later_services, later_downloads = updates(NEXT_TUESDAY)
    assert len(starts) >= 20 and len(later) < 2
    # every PC pulls its updates through the firewall, including the ones that send no endpoint logs
    silent = {h.ip for c in world.clients for h in c.hosts if h.kind in ("workstation", "server") and not h.logs_endpoint}
    assert len(downloads) >= 300 and downloads & silent and not later_downloads
    assert not services and not later_services  # updates don't install services
    assert all(f["User"] == "NT AUTHORITY\\SYSTEM" and f["Description"] != "-" for _, f in starts)
    kinds = {world.host(e.host).kind for e, _ in starts}
    assert "workstation" in kinds and kinds & {"server", "dc"}


def test_rmm_encoded_powershell(ctx, world, tz):
    evts = run(ctx, window(tz, WED, 9, 17))
    scripts = [(e, f) for e, f in windows(evts, "sysmon", 1)
               if f["ParentImage"].endswith("NinjaRMMAgent.exe") and "-EncodedCommand" in f["CommandLine"]]
    assert len({e.host for e, _ in scripts}) >= 20
    assert {world.host(e.host).client for e, _ in scripts} == {"dental", "law", "nonprofit", "mfg"}
    assert all(f["ParentImage"] == RMM_AGENT and f["User"] == "NT AUTHORITY\\SYSTEM" for _, f in scripts)
    blocks = {(e.host, f["ScriptBlockText"]) for e, f in windows(evts, event_id=4104)}
    assert all((e.host, decoded(f["CommandLine"])) in blocks for e, f in scripts)  # script block logging decodes it
    night = run(ctx, window(tz, WED, 0, 7))
    assert not [f for _, f in windows(night, "sysmon", 1) if f["ParentImage"] == RMM_AGENT]


def test_nightly_backup_logons(ctx, world, tz):
    servers = {h.ip for h in world.client("mfg").hosts if h.kind != "workstation"}

    def backups(start, end):
        return [(e, f) for e, f in windows(run(ctx, window(tz, THU, start, end)), event_id=4624)
                if f["LogonType"] == "3" and f["TargetUserName"] == "svc_backup"]

    night = backups(1, 3)
    assert {e.host for e, _ in night} == {"MFG-FS01", "MFG-FS02"}
    assert all(f["IpAddress"] in servers for _, f in night)
    assert not backups(9, 12)
    backup_server = world.host("MFG-BKP01")
    offsite = [f for _, f in of(run(ctx, window(tz, THU, 1, 6)), "fortigate_traffic")
               if f["srcip"] == backup_server.ip and f["dstport"] == "443"]
    (copy,) = offsite  # then a copy goes offsite: gigabytes out at night, a classic exfiltration lookalike
    assert int(copy["sentbyte"]) > 2**30 > int(copy["rcvdbyte"]) and int(copy["duration"]) >= 1800


def test_weekly_scan(ctx, world, tz):
    scanner = world.host("MFG-SCAN01")

    def scan(day):
        evts = run(ctx, window(tz, day, 1, 3))
        denies = [f for _, f in of(evts, "fortigate_traffic") if f["action"] == "deny" and f["srcip"] == scanner.ip]
        logons = {e.host for e, f in windows(evts, event_id=4624) if f["TargetUserName"] == "svc_scan"}
        return denies, logons

    denies, logons = scan(WED)
    later, later_logons = scan(THU)
    assert len(denies) >= 100 and len(later) < 10
    assert len(logons) >= 20 and not later_logons  # a credentialed scan logs on to every machine it reaches


def test_msp_tech_rdp(ctx, world, tz):
    evts = run(ctx, window(tz, WED, 7, 19))
    servers = {h.name for h in world.all_hosts() if h.kind in ("server", "dc")}
    rdp = [(e, f) for e, f in windows(evts, event_id=4624)
           if f["LogonType"] == "10" and f["TargetUserName"].startswith("rmit-") and e.host in servers]
    assert rdp
    tunnels = of(evts, "fortigate_event")
    for e, f in rdp:
        account = f["TargetUserName"]
        assert any(t.time < e.time and tf["action"] == "tunnel-up" and tf["user"] == account
                   and tf["tunnelip"] == f["IpAddress"] for t, tf in tunnels)  # in over the client's SSL VPN
        assert any(pf["SubjectUserName"] == account for p, pf in windows(evts, event_id=4672) if p.host == e.host)
        assert any(o.time > e.time and of_["TargetLogonId"] == f["TargetLogonId"] and of_["LogonType"] == "10"
                   for o, of_ in windows(evts, event_id=4634) if o.host == e.host)
        assert any(t.time > e.time and tf["action"] == "tunnel-down" and tf["user"] == account for t, tf in tunnels)
    week = [e for d in range(5) for e, f in windows(run(ctx, window(tz, WED + timedelta(days=d - 2), 0, 24)),
                                                     event_id=4624)
            if f["LogonType"] == "10" and f["TargetUserName"].startswith("rmit-")]
    assert len(week) >= 10 and all(7 <= hour(tz, e.time) < 17 for e in week)  # business hours, every weekday


def test_remote_support_session(ctx, world, tz):
    evts = run(ctx, window(tz, WED, 7, 19))
    starts = [(e, f) for e, f in windows(evts, "sysmon", 1) if f["Image"].endswith("ScreenConnect.WindowsClient.exe")]
    assert starts
    traffic = of(evts, "fortigate_traffic")
    queries = windows(evts, "sysmon", 22)
    for e, f in starts:
        pc = world.host(e.host)
        assert pc.kind == "workstation" and f["ParentImage"].endswith("ScreenConnect.ClientService.exe")
        assert any(w.host == pc and w.at_desk(e.time) for w in workdays(ctx, world.client(pc.client), WED))
        relay = [(t, tf) for t, tf in traffic if tf["srcip"] == pc.ip and tf["dstport"] == "443" and t.time > e.time
                 and int(tf["duration"]) >= 300]
        assert relay
        assert any(q.host == pc.name and qf["QueryName"].endswith(".screenconnect.com") for q, qf in queries)


def test_hire_and_leaver_events(ctx, world, tz):
    def business_day(day, step):
        while day.weekday() >= 5:
            day += timedelta(days=step)
        return day

    december = {date(2026, 12, d) for d in range(1, 32)}
    hires = [p for c in world.clients for p in c.people if p.hired in december]
    leavers = [p for c in world.clients for p in c.people if p.leaves in december]
    assert {world.client(p.client).ad_domain is None for p in hires + leavers} == {True, False}
    for person in hires:  # the account is ready the business day before the first day
        client = world.client(person.client)
        evts = run(ctx, window(tz, business_day(person.hired - timedelta(days=1), -1), 0, 24))
        if client.ad_domain:
            (created,) = [(e, f) for e, f in windows(evts, event_id=4720) if f["SamAccountName"] == person.sam]
            assert any(f["TargetUserName"] == person.department and f["MemberSid"] == created[1]["TargetSid"]
                       for _, f in windows(evts, event_id=4728))  # joins the department's group
            moment = created[0].time
        else:
            (created,) = [(e, f) for e, f in of(evts, "o365:management:activity")
                          if f["Operation"] == "Add user." and f["ObjectId"] == person.upn]
            assert created[1]["OrganizationId"] == client.tenant_id
            assert created[1]["UserId"].endswith("@" + world.msp.domain)  # the MSP administers small tenants
            moment = created[0].time
        assert 8 <= hour(tz, moment) < 17
    for person in leavers:
        client = world.client(person.client)
        day = business_day(person.leaves, 1)
        evts = run(ctx, window(tz, day, 0, 24))
        if client.ad_domain:
            (disabled,) = [e for e, f in windows(evts, event_id=4725) if f["TargetUserName"] == person.sam]
        else:
            (disabled,) = [e for e, f in of(evts, "o365:management:activity")
                           if f["Operation"] == "Disable account." and f["ObjectId"] == person.upn]
        assert 8 <= hour(tz, disabled.time) < 17
        after = TimeWindow(disabled.time - timedelta(hours=1), disabled.time + timedelta(hours=3))
        later = [e for e in [*(e for g in people_activity(ctx, client, after) for e in g.events), *run(ctx, after)]]
        names = {person.sam.lower(), person.upn.lower(), ctx.windows_name(person).lower()}
        assert not [e for e in later if e.time > disabled.time and {  # nothing after the disable itself
            str(v).lower() for k, v in parse_fields(e).items()
            if k in ("TargetUserName", "properties.userPrincipalName")} & names]


def test_it_activity_is_the_same_however_time_is_cut(world, tz):
    """Ten-second ticks give exactly the events of one long window, sessions that run past a tick included."""
    probe = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(0))
    support = min(e.time for e, f in windows(run(probe, window(tz, WED, 7, 19)), "sysmon", 1)
                  if f["Image"].endswith("ScreenConnect.WindowsClient.exe"))
    start = datetime.fromtimestamp((support - timedelta(minutes=5)).timestamp() // 10 * 10, tz=UTC)
    whole = TimeWindow(start, start + timedelta(minutes=50))

    def cut(windows_):
        records, procs, out = RecordCounter(), ProcessTable(world.seed), []
        for w in windows_:
            evts = run(ActionContext(world, tz, records, procs, Random(w.start.isoformat())), w)
            assert all(w.start <= e.time < w.end for e in evts)
            out += evts
        return sorted(out, key=lambda e: (e.time, e.raw))

    ticks = [TimeWindow(whole.start + timedelta(seconds=s), whole.start + timedelta(seconds=s + 10))
             for s in range(0, 3000, 10)]
    one, many = cut([whole]), cut(ticks)
    assert len(one) > 50 and [e.raw for e in one] == [e.raw for e in many]
    assert max(int(f["duration"]) for _, f in of(many, "fortigate_traffic")) >= 300
    numbers = defaultdict(list)
    for e, f in windows(many):
        numbers[(e.host, f["Channel"])].append(int(f["EventRecordID"]))
    assert all(n == list(range(1, len(n) + 1)) for n in numbers.values())
