"""exposed_service's own checks: what makes each detection fire, and what tells the twin from the real thing."""
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.activity.people import workdays
from siemsim.engine import attack
from siemsim.engine.attack import known_addresses
from siemsim.engine.family import plan_incident, stage_context
from siemsim.engine.registry import get_family, load_builtin_families
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import parse_fields
from siemsim.scenarios.exposed_service.family import ExposedService

START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)  # 10:30 in Chicago
SPACING = timedelta(minutes=97)
FAMILY = ExposedService()
SEEDS = range(40)
SECURITY, SYSMON = "XmlWinEventLog:Security", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
SERVERS = {"law": "LAW-SRV01", "mfg": "MFG-APP01"}
WRONG_PASSWORD, NO_SUCH_USER = "0xc000006a", "0xc0000064"
COMMAND_TECHNIQUES = {"whoami /all": "T1033", "net localgroup administrators": "T1069.001", "ipconfig /all": "T1016",
                      "systeminfo": "T1082", 'net group "domain admins" /domain': "T1069.002"}


class Played:
    def __init__(self, world, tz, seed, tier=2, twin=False, window=timedelta(minutes=75)):
        start = START + seed * SPACING
        self.world, self.tz = world, tz
        self.plan = plan_incident(FAMILY, world, seed, start, start + window, tier, twin, f"inc-{seed:x}-0")
        records, procs = RecordCounter(), ProcessTable(world.seed)
        self.events, self.by_stage, self.contexts = [], [], []
        for stage in self.plan.stages:
            sc = stage_context(world, tz, records, procs, self.plan, stage)
            self.by_stage.append([e for g in stage.emit(sc, stage.at) for e in g.events])
            self.events += self.by_stage[-1]
            self.contexts.append(sc)
        self.client = world.client(self.plan.client)
        self.server = next(iter(self.plan.truth.hosts))

    def _fields(self, events, source):
        out = []
        for e in self.events if events is None else events:
            if e.source == source:
                out.append({**parse_fields(e), "_time": e.time, "_host": e.host})
        return out

    def security(self, code, events=None) -> list[dict]:
        return [f for f in self._fields(events, SECURITY) if f["EventID"] == str(code)]

    def sysmon(self, code, events=None) -> list[dict]:
        return [f for f in self._fields(events, SYSMON) if f["EventID"] == str(code)]

    def firewall(self, events=None) -> list[dict]:
        return [{**parse_fields(e), "_time": e.time} for e in (self.events if events is None else events)
                if e.sourcetype == "fortigate_traffic"]

    def attacker(self) -> str:
        return next(iter(self.plan.truth.external))

    def remote_desktop(self) -> dict:
        logons = [f for f in self.security(4624) if f["LogonType"] == "10"]
        assert len(logons) == 1
        return logons[0]

    def misses(self, events=None) -> list[dict]:
        return self.security(4625, self.by_stage[0] if events is None else events)


def played(world, tz, *, twin=False, tiers=(1, 2)) -> list[Played]:
    return [Played(world, tz, seed, tier, twin) for tier in tiers for seed in SEEDS]


def technique_set(p: Played) -> set[str]:
    return set(p.plan.truth.techniques)


def test_registered_as_a_builtin_family():
    assert "exposed_service" in [f.family_id for f in load_builtin_families()]
    assert isinstance(get_family("exposed_service"), ExposedService)


def test_only_the_servers_on_the_internet_are_reached(world, tz):
    seen = set()
    for p in played(world, tz) + played(world, tz, twin=True):
        assert p.server == SERVERS[p.client.key] and "internet_exposed" in world.host(p.server).roles
        assert {f["_host"] for f in p.security(4625) + p.security(4624)} == {p.server}
        seen.add(p.server)
    assert seen == set(SERVERS.values())


def test_guessing_misses_ten_or_more_times_at_the_administrator_then_gets_in(world, tz):
    guesses = [p for p in played(world, tz) if "T1110.001" in technique_set(p)]
    assert guesses
    for p in guesses:
        assert p.client.key == "law"  # mfg's domain locks an account after five bad passwords
        misses = p.misses()
        assert len(misses) >= 10 and {f["TargetUserName"] for f in misses} == {"Administrator"}
        assert {(f["IpAddress"], f["LogonType"], f["SubStatus"]) for f in misses} == {(p.attacker(), "3",
                                                                                        WRONG_PASSWORD)}
        hit = [f for f in p.security(4624, p.by_stage[0]) if f["LogonType"] == "3"][0]
        assert (hit["TargetUserName"], hit["IpAddress"]) == ("Administrator", p.attacker())
        assert hit["_time"] > max(f["_time"] for f in misses)


def test_spraying_tries_fifteen_or_more_names_once_each(world, tz):
    sprays = [p for p in played(world, tz) if "T1110.003" in technique_set(p)]
    assert sprays and {p.client.key for p in sprays} == {"mfg"}  # only the domain-joined server is sprayed
    for p in sprays:
        misses = p.misses()
        tried = Counter(f["TargetUserName"] for f in misses)
        hit = [f for f in p.security(4624, p.by_stage[0]) if f["LogonType"] == "3"][0]
        assert set(tried.values()) == {1} and hit["TargetUserName"] not in tried and len(tried) + 1 >= 15
        assert {f["IpAddress"] for f in misses} == {hit["IpAddress"]} == {p.attacker()}
        staff = {x.sam for x in p.client.people}
        assert len(set(tried) & staff) >= 10
        unknown = {f["TargetUserName"] for f in misses if f["SubStatus"] == NO_SUCH_USER}
        assert unknown and not unknown & staff and set(tried) - staff == unknown


def test_every_try_is_its_own_connection_to_the_servers_remote_desktop(world, tz):
    for p in played(world, tz):
        stage = p.by_stage[0]
        server = world.host(p.server)
        tries = len(p.misses()) + 1
        sessions = [f for f in p.firewall(stage) if f["srcip"] == p.attacker()]
        assert len(sessions) == tries
        assert {(f["dstport"], f["tranip"], f["srcintfrole"], f["action"]) for f in sessions} == {
            ("3389", server.ip, "wan", "close")}


def test_the_account_that_worked_signs_in_over_remote_desktop_from_the_same_address(world, tz):
    for p in played(world, tz):
        hit = [f for f in p.security(4624, p.by_stage[0]) if f["LogonType"] == "3"][0]
        rdp = p.remote_desktop()
        assert (rdp["TargetUserName"], rdp["IpAddress"]) == (hit["TargetUserName"], p.attacker())
        assert rdp["_time"] > hit["_time"]
        assert any(f["SubjectUserName"] == rdp["TargetUserName"] for f in p.security(4672))  # an admin


def test_the_account_that_gets_in_is_an_admin_on_the_server(world, tz):
    admins = set()
    for p in played(world, tz):
        account = p.remote_desktop()["TargetUserName"]
        if p.client.key == "law":
            assert account == "Administrator" and p.plan.truth.users == set()
        else:
            person = next(x for x in p.client.people if x.sam == account)
            assert person.role == "it_admin" or person.privileged
            assert p.plan.truth.users == {person.id}
            admins.add(account)
    assert len(admins) >= 3


def test_the_commands_after_signing_in_list_their_techniques(world, tz):
    for p in played(world, tz, tiers=(2,)):
        commands = [f["CommandLine"] for f in p.sysmon(1, p.by_stage[1]) if f["CommandLine"] in COMMAND_TECHNIQUES]
        assert 3 <= len(commands) <= 5 and len(set(commands)) == len(commands)
        assert ('net group "domain admins" /domain' in commands) <= (p.client.key == "mfg")
        valid = "T1078.002" if p.client.key == "mfg" else "T1078.003"
        assert set(p.plan.stages[1].techniques) == {"T1133", "T1021.001", valid} | {COMMAND_TECHNIQUES[c]
                                                                                    for c in commands}
        assert p.plan.truth.initial_access == "T1133"


def test_keeping_access_adds_an_administrator_or_a_service_that_starts_with_windows(world, tz):
    for p in played(world, tz, tiers=(2,)):
        last = p.by_stage[2]
        if "T1136.001" in technique_set(p):
            created = p.security(4720, last)
            assert len(created) == 1 and created[0]["TargetDomainName"] == p.server  # a local account
            added = [f for f in p.security(4732, last) if f["TargetUserName"] == "Administrators"]
            assert [f["MemberSid"] for f in added] == [created[0]["TargetSid"]]
            assert not p.security(4697)
        else:
            assert "T1543.003" in technique_set(p)
            installed = p.security(4697, last)
            assert len(installed) == 1 and installed[0]["ServiceStartType"] == "2"
            program = installed[0]["ServiceFileName"]
            assert program.lower().startswith(("c:\\users\\public\\", "c:\\programdata\\"))
            copied = [f for f in p.sysmon(11, last) if f["TargetFilename"] == program]
            assert copied and copied[0]["Image"].lower().endswith("\\explorer.exe")
            assert copied[0]["_time"] < installed[0]["_time"]
            assert not p.security(4720)


def test_the_firewall_logs_the_remote_desktop_connection_when_the_attacker_disconnects(world, tz):
    for p in played(world, tz, tiers=(2,)):
        rdp = p.remote_desktop()
        closed = [f for f in p.firewall(p.by_stage[2]) if f["srcip"] == p.attacker()]
        assert len(closed) == 1 and closed[0]["dstport"] == "3389"
        assert closed[0]["_time"] == max(e.time for e in p.events)
        assert int(closed[0]["duration"]) >= (closed[0]["_time"] - rdp["_time"]).total_seconds() - 1
    for p in played(world, tz, tiers=(1,)):  # still connected when the incident ends
        assert all(f["srcip"] != p.attacker() or f["_time"] < p.remote_desktop()["_time"] for f in p.firewall())


def test_each_variant_turns_up_across_seeds(world, tz):
    techniques = [technique_set(p) for p in played(world, tz)]
    for technique in ("T1110.001", "T1110.003", "T1136.001", "T1543.003"):
        assert any(technique in s for s in techniques), technique


def test_the_attackers_address_is_nobodys_home_or_office(world, tz, monkeypatch):
    """Even when the draw lands on someone's home or an office, as it does for a few incidents in a thousand."""
    known = sorted(known_addresses(world))
    draws, draw = iter(known[:3]), attack.external_ip
    monkeypatch.setattr(attack, "external_ip", lambda rng, **kwargs: next(draws, None) or draw(rng, **kwargs))
    p = Played(world, tz, 0)
    assert p.attacker() not in known and next(draws, None) is None  # it drew all three and passed them by


def _technician(p: Played):
    return next(x for x in p.world.msp.people if x.id in p.plan.truth.users)


def test_the_twin_is_a_technician_connecting_from_where_they_are(world, tz):
    places = set()
    for p in played(world, tz, twin=True):
        tech = _technician(p)
        assert tech.role == "msp_tech" and not p.plan.truth.external
        rdp = p.remote_desktop()
        assert (rdp["TargetUserName"], rdp["TargetDomainName"]) == (tech.sam, p.client.ad_domain or p.server)
        start = p.plan.start  # the whereabouts is read once, at the incident's start
        ctx = p.contexts[0].action
        day = next((w for w in workdays(ctx, world.msp, start.astimezone(tz).date()) if w.person.id == tech.id), None)
        there = day is not None and (day.mode == "travel" or day.plan.arrive <= start <= day.plan.leave)
        assert rdp["IpAddress"] == (day.ip if there else tech.home_ip)
        places.add("office" if rdp["IpAddress"] == world.msp.egress_ip else "away")
        misses = p.misses()
        assert 1 <= len(misses) <= 3
        assert {(f["TargetUserName"], f["IpAddress"], f["SubStatus"]) for f in misses} == {
            (tech.sam, rdp["IpAddress"], WRONG_PASSWORD)}
    assert places == {"office", "away"}


def test_the_twin_signs_off_and_the_firewall_logs_the_whole_connection(world, tz):
    for p in played(world, tz, twin=True, tiers=(2,)):
        rdp, tech = p.remote_desktop(), _technician(p)
        off = p.security(4647, p.by_stage[2])
        assert [f["TargetUserName"] for f in off] == [tech.sam]
        closed = [f for f in p.firewall(p.by_stage[2]) if f["srcip"] == rdp["IpAddress"]]
        assert len(closed) == 1 and closed[0]["dstport"] == "3389"
        assert int(closed[0]["duration"]) >= (off[0]["_time"] - rdp["_time"]).total_seconds()


def test_some_twins_install_the_servers_application_update(world, tz):
    updates = 0
    for p in played(world, tz, twin=True, tiers=(2,)):
        installed = p.security(4697)
        if installed:
            updates += 1
            assert len(installed) == 1 and installed[0]["SubjectUserSid"] == "S-1-5-18"  # by the computer itself
            assert installed[0]["ServiceFileName"].strip('"').startswith("C:\\Program Files\\")
    assert 0 < updates < len(SEEDS)


def test_hints_read_the_same_for_the_real_thing_and_the_twin(world, tz):
    hints = {tuple(p.plan.truth.hints) for p in played(world, tz) + played(world, tz, twin=True)}
    assert len(hints) == 1 and len(next(iter(hints))) == 3


def test_the_truth_explains_with_the_incidents_own_details(world, tz):
    for p in played(world, tz):
        text = p.plan.truth.explanation
        assert p.server in text and p.attacker() in text and p.remote_desktop()["TargetUserName"] in text
        if p.plan.tier == 2:
            names = [f["TargetUserName"] for f in p.security(4720)] + [f["ServiceName"] for f in p.security(4697)]
            assert names and all(n in text for n in names)
        assert len(p.plan.truth.ideal_response) >= 2 and p.attacker() in " ".join(p.plan.truth.ideal_response)
    for p in played(world, tz, twin=True):
        assert _technician(p).display_name in p.plan.truth.explanation and p.server in p.plan.truth.explanation


@pytest.mark.parametrize("twin", [False, True], ids=["real", "twin"])
def test_every_stage_marks_what_it_shows(world, tz, twin):
    for p in played(world, tz, twin=twin):
        for sc, events in zip(p.contexts, p.by_stage):
            assert sc.marked and all(event in events for _, event in sc.marked)
