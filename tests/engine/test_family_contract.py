import sys
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.engine import registry
from siemsim.engine.registry import load_builtin_families
from siemsim.engine.contract import check_family
from siemsim.actions.context import ProcessTable
from siemsim.engine.family import IncidentTruth, plan_incident, stage_context, staff
from siemsim.formats.records import RecordCounter
from tests.engine.dummy import DummyFamily

START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize("family", load_builtin_families(), ids=lambda f: f.family_id)
def test_builtin_family_contract(family, world):
    assert check_family(family, world) == []


def test_dummy_family_passes_contract(world):
    assert check_family(DummyFamily(), world) == []


def test_contract_catches_leaky_family(world):
    problems = check_family(DummyFamily(leak=True), world, seeds=range(2))
    assert any("'dummy_family'" in p for p in problems), problems


@pytest.mark.parametrize("options, fragment", [
    ({"word": "Scenario"}, "contains 'Scenario'"),
    ({"word": "attack"}, "contains 'attack'"),
    ({"word": "HACKER"}, "contains 'HACKER'"),
    ({"word": "inc-0-0"}, "contains 'inc-0-0'"),  # the incident id
    ({"nondeterministic": True}, "differs between two runs"),
    ({"wrong_id": True}, "plan.incident_id"),
    ({"extra_tier1_stage": True}, "tier 1 needs exactly 1 stage"),
    ({"short_tier2": True}, "tier 2 needs at least 3 stages"),
    ({"late": True}, "stage times"),
    ({"same_time": True}, "stage times"),
    ({"no_events": True}, "emitted no events"),
    ({"invalid_event": True}, "invalid XmlWinEventLog event"),
    ({"late_events": True}, "outside its stage time and latest_end"),
    ({"one_source": True}, "writes to only 1 source"),
    ({"no_keys": True}, "recorded no key event"),
    ({"stray_key": True}, "marked a key event it didn't emit"),
    ({"outsider": True}, "works for"),
    ({"outsider": True}, "belongs to"),
    ({"ghost": True}, "user mfg-9999 isn't in the world"),
    ({"ghost": True}, "host GHOST-WS01 isn't in the world"),
    ({"nobody": True}, "names no users or hosts"),
    ({"mismatched_truth": True}, "the truth names family"),
    ({"bad_seq": True}, "stage numbers"),
    ({"foreign_event": True}, "wrote an event for"),
    ({"bad_intel": True}, "Intel entry"),
    ({"leaver": True, "client": "nonprofit"}, "isn't employed on"),
    ({"quiet_host": True}, "logs no endpoint events"),
    ({"extra_entity": True}, "the stages name"),
    ({"wrong_verdict": True}, "expected_verdict"),
    ({"technique": "1033"}, "'1033' isn't an ATT&CK technique ID"),
    ({"technique": "T1999"}, "'T1999' isn't an ATT&CK technique ID"),
    ({"technique": "T1070.001"}, "MITRE replaced 'T1070.001' with T1685.005"),
    ({"two_hints": True}, "tier 1 needs 3 hints"),
    ({"one_response": True}, "ideal_response"),
    ({"whole_seconds": True}, "fall on a whole second"),
    ({"tiers": frozenset({1, 3})}, "tier 3 isn't a phase-1 tier"),
    ({"slow": True}, "15 min: stage times"),  # fits 75 minutes, not the 15 a late incident gets
])
def test_contract_catches_each_broken_rule(world, options, fragment):
    family = DummyFamily(**{"client": "mfg", **options})
    problems = check_family(family, world, seeds=range(2))
    assert any(fragment in p for p in problems), problems


@pytest.mark.parametrize("options, fragment", [
    ({"same_victim": True}, "distinct victim sets"),
    ({"fixed_gaps": True}, "distinct stage-gap patterns"),
])
def test_contract_wants_variety_across_seeds(world, options, fragment):
    problems = check_family(DummyFamily(**options), world)
    assert any(fragment in p for p in problems), problems


def test_contract_allows_fortigate_field_names(world):
    assert check_family(DummyFamily(ips=True, client="mfg"), world, seeds=range(2)) == []  # attack= is a field name


def test_contract_allows_an_msp_technician_as_a_user(world):
    """A technician acts at every client, so the contract accepts one as an incident's user."""
    assert check_family(DummyFamily(msp_user=True, client="mfg"), world, seeds=range(2)) == []


def test_contract_reports_each_problem_once(world):
    problems = check_family(DummyFamily(leak=True, client="mfg"), world, seeds=range(3))
    (leak,) = [p for p in problems if "'dummy_family'" in p]
    assert "more like it" in leak and len(problems) == len(set(problems))


def test_stage_context_marks_key_events(world, tz):
    family = DummyFamily()
    plan = plan_incident(family, world, 5, START, START + timedelta(minutes=75), 2, False, "inc-5-0")
    assert plan.plan_seed == 5 and plan.truth.key_events == []
    stage = plan.stages[0]
    sc = stage_context(world, tz, RecordCounter(), ProcessTable(world.seed), plan, stage)
    (group,) = stage.emit(sc, stage.at)
    (key,) = plan.truth.key_events
    assert sc.marked == [(key, group.events[-1])]
    assert (key.at, key.host, key.source) == (group.events[-1].time, group.events[-1].host, group.events[-1].source)
    assert key.spl.startswith(f'index=sysmon host="{group.events[-1].host}"')
    again = stage_context(world, tz, RecordCounter(), ProcessTable(world.seed), plan, stage)
    assert [e.raw for e in stage.emit(again, stage.at)[0].events] == [e.raw for e in group.events]  # same events


def test_staff_excludes_shared_accounts_and_leavers(world):
    nonprofit = world.client("nonprofit")
    people = staff(nonprofit, START - timedelta(days=4), START - timedelta(days=4))  # 2026-12-05
    assert "nonprofit-0006" not in {p.id for p in people}  # leaves on 2026-12-06: the day after, somewhere
    assert all(p.role not in ("service", "shared") for p in people) and len(people) > 20
    earlier = staff(nonprofit, START - timedelta(days=6), START - timedelta(days=6))
    assert "nonprofit-0006" in {p.id for p in earlier}
    dental = world.client("dental")  # dental-0017 starts on 2026-12-02
    first_day = datetime(2026, 12, 2, 18, 0, tzinfo=timezone.utc)
    assert "dental-0017" not in {p.id for p in staff(dental, first_day, first_day)}  # still the 1st somewhere
    assert "dental-0017" in {p.id for p in staff(dental, first_day + timedelta(days=1), first_day + timedelta(days=1))}


def test_registry_registers_and_finds_families(monkeypatch):
    monkeypatch.setattr(registry, "_FAMILIES", {})
    second, first = DummyFamily(family_id="zeta"), DummyFamily(family_id="alpha")
    assert registry.register(second) is second and registry.register(first) is first
    registry.register(first)  # registering the same family again is harmless
    assert registry.families() == [first, second] and registry.get_family("zeta") is second
    with pytest.raises(ValueError, match="alpha"):
        registry.register(DummyFamily(family_id="alpha", client="mfg"))
    with pytest.raises(KeyError, match="omega"):
        registry.get_family("omega")


def test_load_builtin_families_imports_the_scenarios(monkeypatch):
    monkeypatch.setattr(registry, "_FAMILIES", {})
    monkeypatch.delitem(sys.modules, "siemsim.scenarios", raising=False)
    assert "identity_m365" in [f.family_id for f in registry.load_builtin_families()]
    assert "siemsim.scenarios" in sys.modules


def test_truth_starts_empty():
    truth = IncidentTruth("f", "Title", "benign", "mfg")
    assert (truth.users, truth.hosts, truth.external, truth.techniques, truth.key_events, truth.hints) == (
        set(), set(), set(), [], [], [])
    assert truth.initial_access is None and truth.ideal_response == [] and truth.explanation == ""
