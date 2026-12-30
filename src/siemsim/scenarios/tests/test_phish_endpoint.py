"""phish_endpoint's own checks: the Office-to-shell foothold, the spread, and the benign reporting-macro twin."""
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.engine import attack
from siemsim.engine.attack import known_addresses
from siemsim.engine.family import plan_incident, stage_context
from siemsim.engine.registry import get_family, load_builtin_families
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields
from siemsim.scenarios.phish_endpoint.family import PhishEndpoint

START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)  # 10:30 in Chicago
SPACING = timedelta(minutes=97)
FAMILY = PhishEndpoint()
SEEDS = range(40)
SECURITY, SYSMON = "XmlWinEventLog:Security", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
OFFICE = ("WINWORD.EXE", "EXCEL.EXE")
DUMP_ACCESS = ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")
KNOWN_GOOD = ("csrss.exe", "wininit.exe", "wmiprvse.exe", "msmpeng.exe", "mssense.exe")


class Played:
    def __init__(self, world, tz, seed, tier=2, twin=False, window=timedelta(minutes=75)):
        start = START + seed * SPACING
        self.world = world
        self.plan = plan_incident(FAMILY, world, seed, start, start + window, tier, twin, f"inc-{seed:x}-0")
        records, procs = RecordCounter(), ProcessTable(world.seed)
        self.events, self.by_stage, self.contexts = [], [], []
        for stage in self.plan.stages:
            sc = stage_context(world, tz, records, procs, self.plan, stage)
            self.by_stage.append([e for g in stage.emit(sc, stage.at) for e in g.events])
            self.events += self.by_stage[-1]
            self.contexts.append(sc)
        self.client = world.client(self.plan.client)
        self.victim = next(p for p in self.client.people if p.id in self.plan.truth.users)

    def fields(self, source, event_id, events=None):
        out = []
        for e in (self.events if events is None else events):
            if e.source == source:
                f = parse_fields(e)
                if f.get("EventID") == str(event_id):
                    out.append({**f, "_host": e.host, "_time": e.time})
        return out

    def firewall(self, events=None):
        return [{**parse_fields(e), "_time": e.time} for e in (self.events if events is None else events)
                if e.sourcetype == "fortigate_traffic"]

    def office_to_shell(self, events=None):
        return [f for f in self.fields(SYSMON, 1, events)
                if f["ParentImage"].rsplit("\\", 1)[-1].upper() in OFFICE
                and f["Image"].rsplit("\\", 1)[-1].lower() == "powershell.exe"]

    def encoded_powershell(self, events=None):
        import re
        return [f for f in self.fields(SYSMON, 1, events)
                if f["Image"].rsplit("\\", 1)[-1].lower() == "powershell.exe"
                and re.search(r"\s[-/](e|ec|en|enc\w*)\s", f["CommandLine"], re.I)]

    def c2(self) -> str:
        return next(iter(self.plan.truth.external), "")

    def beacons(self, events=None):
        return [f for f in self.firewall(events) if f["dstip"] == self.c2()]

    def lsass_opens(self, events=None):
        return [f for f in self.fields(SYSMON, 10, events) if f["TargetImage"].lower().endswith("lsass.exe")]


def played(world, tz, *, twin=False, tiers=(1, 2)) -> list[Played]:
    return [Played(world, tz, seed, tier, twin) for tier in tiers for seed in SEEDS]


def techniques(p: Played) -> set[str]:
    return set(p.plan.truth.techniques)


def test_registered_as_a_builtin_family():
    assert "phish_endpoint" in [f.family_id for f in load_builtin_families()]
    assert isinstance(get_family("phish_endpoint"), PhishEndpoint)


def test_an_office_app_spawns_an_encoded_powershell_on_the_victims_workstation(world, tz):
    for p in played(world, tz):
        ws = p.world.host(p.victim.workstation)
        shells = p.office_to_shell(p.by_stage[0])
        assert len(shells) == 1 and shells[0]["_host"] == ws.name
        encoded = p.encoded_powershell(p.by_stage[0])
        assert shells[0]["Image"] in {e["Image"] for e in encoded}  # the office child is the encoded shell
        assert {"T1059.001", "T1027"} <= set(p.plan.stages[0].techniques)


def test_the_payload_beacons_to_a_rare_external_address_many_times(world, tz):
    for p in played(world, tz):
        ws = p.world.host(p.victim.workstation)
        beacons = p.beacons(p.by_stage[0])
        assert len(beacons) >= 30
        assert {b["srcip"] for b in beacons} == {ws.ip} and {b["dstip"] for b in beacons} == {p.c2()}
        assert all(b["srccountry"] == "Reserved" for b in beacons)
        assert {b["dstcountry"] for b in beacons} != {"Reserved"}  # the C2 is out on the internet
        span = max(b["_time"] for b in beacons) - min(b["_time"] for b in beacons)
        assert span <= timedelta(hours=1)  # within fw_rare_destination's "recent" hour
        assert "T1071.001" in set(p.plan.stages[0].techniques)


def test_the_delivery_variants_both_turn_up_and_set_initial_access(world, tz):
    access = {}
    for p in played(world, tz):
        ia = p.plan.truth.initial_access
        assert ia in ("T1566.001", "T1566.002") and ia in p.plan.stages[0].techniques
        access.setdefault(ia, 0)
        access[ia] += 1
    assert set(access) == {"T1566.001", "T1566.002"}


def test_a_dumping_tool_opens_lsass_outside_the_known_good_list(world, tz):
    for p in played(world, tz, tiers=(2,)):
        opens = p.lsass_opens(p.by_stage[1])
        assert opens
        for o in opens:
            assert o["GrantedAccess"] in DUMP_ACCESS
            assert o["SourceImage"].rsplit("\\", 1)[-1].lower() not in KNOWN_GOOD
            assert o["_host"] == p.world.host(p.victim.workstation).name
        assert "T1003.001" in set(p.plan.stages[1].techniques)


def test_discovery_commands_run_from_the_shell(world, tz):
    for p in played(world, tz, tiers=(2,)):
        starts = p.fields(SYSMON, 1, p.by_stage[1])
        commands = [s["CommandLine"] for s in starts if s["Image"].rsplit("\\", 1)[-1].lower()
                    in ("whoami.exe", "systeminfo.exe", "ipconfig.exe", "net.exe")]
        assert len(commands) >= 3
        assert {"T1033", "T1082", "T1016"} & set(p.plan.stages[1].techniques)


def test_the_spread_reaches_a_second_logging_host_in_the_same_client(world, tz):
    seconds = set()
    for p in played(world, tz, tiers=(2,)):
        ws = p.world.host(p.victim.workstation)
        second = next(h for h in p.plan.truth.hosts if h != ws.name)
        host2 = p.world.host(second)
        assert host2.logs_endpoint and host2.client == p.client.key and host2.name != ws.name
        logons = [f for f in p.fields(SECURITY, 4624, p.by_stage[2]) if f["LogonType"] == "3"
                  and f["_host"] == host2.name]
        assert logons and {f["IpAddress"] for f in logons} == {ws.ip}  # the logon comes from the workstation
        copied = [f for f in p.fields(SYSMON, 11, p.by_stage[2]) if f["_host"] == host2.name]
        assert copied  # a tool carried across: lateral tool transfer
        assert {"T1021.002", "T1570"} <= set(p.plan.stages[2].techniques)
        seconds.add(second)
    assert len(seconds) >= 5


def test_persistence_installs_a_service_or_adds_an_administrator_on_the_second_host(world, tz):
    variants = set()
    for p in played(world, tz, tiers=(2,)):
        ws = p.world.host(p.victim.workstation)
        host2 = next(h for h in p.plan.truth.hosts if h != ws.name)
        if "T1543.003" in techniques(p):
            installed = [f for f in p.fields(SECURITY, 4697, p.by_stage[2]) if f["_host"] == host2]
            assert len(installed) == 1 and installed[0]["ServiceFileName"].lower().startswith(
                ("c:\\users\\public\\", "c:\\programdata\\"))
            assert not p.fields(SECURITY, 4732, p.by_stage[2])
            variants.add("service")
        else:
            assert "T1098" in techniques(p)
            added = [f for f in p.fields(SECURITY, 4732, p.by_stage[2]) if f["_host"] == host2]
            assert added and all(f["TargetUserName"] == "Administrators" for f in added)
            assert not p.fields(SECURITY, 4697, p.by_stage[2])
            variants.add("admin")
    assert variants == {"service", "admin"}


def test_the_c2_address_is_nobodys_home_or_office(world, tz, monkeypatch):
    known = sorted(known_addresses(world))
    draws, draw = iter(known[:3]), attack.external_ip
    monkeypatch.setattr(attack, "external_ip", lambda rng, **kwargs: next(draws, None) or draw(rng, **kwargs))
    p = Played(world, tz, 0)
    assert p.c2() not in known and next(draws, None) is None


def test_every_real_incident_trips_the_two_office_rules_that_the_twin_also_trips(world, tz):
    for p in played(world, tz):
        assert p.office_to_shell() and p.encoded_powershell()


def test_the_twin_runs_a_reporting_macro_that_never_leaves_the_workstation(world, tz):
    for p in played(world, tz, twin=True):
        ws = p.world.host(p.victim.workstation)
        assert p.office_to_shell() and p.encoded_powershell()  # trips the same two Office rules
        assert not p.lsass_opens()  # never touches credentials
        assert not p.plan.truth.external and p.plan.truth.hosts == {ws.name}  # one host, no external indicator
        assert all(f["LogonType"] != "3" for f in p.fields(SECURITY, 4624))  # no spread to another host
        assert not p.fields(SECURITY, 4697) and not p.fields(SECURITY, 4732)  # no persistence
        external = [f for f in p.firewall() if f.get("srccountry") == "Reserved"
                    and f.get("dstcountry") not in (None, "Reserved")]
        busiest = Counter(f["dstip"] for f in external)
        assert max(busiest.values(), default=0) < 30  # too few connections to any one address to look like C2


def test_the_twin_only_talks_to_a_well_known_endpoint_many_hosts_share(world, tz):
    from siemsim.world.addresses import WELL_KNOWN
    common = {ip for ips in WELL_KNOWN.values() for ip in ips}
    for p in played(world, tz, twin=True):
        external = {f["dstip"] for f in p.firewall() if f.get("srccountry") == "Reserved"
                    and f.get("dstcountry") not in (None, "Reserved")}
        assert external and external <= common  # only well-known destinations, never a rare one


def test_hints_read_the_same_for_the_real_thing_and_the_twin(world, tz):
    hints = {tuple(p.plan.truth.hints) for p in played(world, tz) + played(world, tz, twin=True)}
    assert len(hints) == 1 and len(next(iter(hints))) == 3


def test_the_truth_explains_with_the_incidents_own_details(world, tz):
    for p in played(world, tz):
        ws = p.world.host(p.victim.workstation)
        text = p.plan.truth.explanation
        assert p.victim.display_name in text and ws.name in text and p.c2() in text
        if p.plan.tier == 2:
            second = next(h for h in p.plan.truth.hosts if h != ws.name)
            assert second in text
        assert len(p.plan.truth.ideal_response) >= 2
    for p in played(world, tz, twin=True):
        assert p.victim.display_name in p.plan.truth.explanation


@pytest.mark.parametrize("twin", [False, True], ids=["real", "twin"])
def test_every_stage_marks_what_it_shows(world, tz, twin):
    for p in played(world, tz, twin=twin):
        for sc, events in zip(p.contexts, p.by_stage):
            assert sc.marked and all(event in events for _, event in sc.marked)
