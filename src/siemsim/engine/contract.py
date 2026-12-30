"""The rules every incident family keeps, checked by planning and playing it across seeds, tiers and twin flags.

check_family returns the problems it found, each once with the first place it happened; an empty list means
the family keeps the contract.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable
from zoneinfo import ZoneInfo

from siemsim.actions.context import ProcessTable
from siemsim.engine.family import (INTEL_KINDS, VERDICTS, Family, IncidentPlan, KeyEvent, PlannedStage,
                                   plan_incident, stage_context)
from siemsim.formats.event import Event
from siemsim.formats.records import RecordCounter
from siemsim.formats.schemas import FORTIGATE_SOURCETYPES
from siemsim.formats.validate import parse_fields, validate
from siemsim.grading.attack_ids import REPLACED, TECHNIQUES
from siemsim.world.model import World

CONTRACT_TZ = ZoneInfo("America/Chicago")
CONTRACT_START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)  # a Wednesday, 10:30 in Chicago
SEED_SPACING = timedelta(minutes=97)  # each seed starts at another time of day
WINDOWS = (timedelta(minutes=15), timedelta(minutes=75))  # the least and a lot of time an incident gets
PHASE_1_TIERS = (1, 2)
HINTS = 3
MIN_RESPONSES = 2
MIN_SOURCES = 2
MIN_DISTINCT = 5  # victim sets and stage-gap patterns, across 20 seeds
WHOLE_SECOND_LIMIT = 0.10
GIVEAWAYS = re.compile(r"\b(twin|scenario|attack|malicious|evil|hacker)\b", re.IGNORECASE)


@dataclass
class _Played:
    stage: PlannedStage
    events: list[Event]
    marked: list[tuple[KeyEvent, Event]]


class _Report:
    """Problems, each reported once, with the first place it happened and how many more there were."""

    def __init__(self) -> None:
        self._first: dict[str, str] = {}
        self._count: Counter[str] = Counter()

    def add(self, key: str, message: str) -> None:
        self._count[key] += 1
        self._first.setdefault(key, message)

    def lines(self) -> list[str]:
        return [message if self._count[key] == 1 else f"{message} (and {self._count[key] - 1} more like it)"
                for key, message in self._first.items()]


def check_family(family: Family, world: World, seeds: Iterable[int] = range(20)) -> list[str]:
    report = _Report()
    seeds = list(seeds)
    need = min(MIN_DISTINCT, len(seeds))
    if not family.tiers:
        report.add("tiers", f"{family.family_id} supports no tier")
    events = whole = 0
    for tier in sorted(family.tiers):
        if tier not in PHASE_1_TIERS:
            report.add(f"tier {tier}", f"tier {tier} isn't a phase-1 tier (1 or 2)")
            continue
        for twin in (False, True):
            kind = "twin" if twin else "real"
            victims, gaps = set(), set()
            for seed in seeds:
                start = CONTRACT_START + seed * SEED_SPACING
                for window in WINDOWS:
                    where = f"seed {seed}, tier {tier}, {kind}, {window.seconds // 60} min"
                    incident_id = f"inc-{seed:x}-0"
                    plan = plan_incident(family, world, seed, start, start + window, tier, twin, incident_id)
                    again = plan_incident(family, world, seed, start, start + window, tier, twin, incident_id)
                    played, replayed = _play(world, plan), _play(world, again)
                    if _shape(plan, played) != _shape(again, replayed):
                        report.add("determinism", f"{where}: the plan differs between two runs with the same seed")
                    _check_plan(report, where, family, world, plan, played,
                                dict(incident_id=incident_id, tier=tier, is_twin=twin, start=start,
                                     latest_end=start + window))
                    times = [e.time for p in played for e in p.events]
                    events += len(times)
                    whole += sum(t.microsecond == 0 for t in times)
                    if window == WINDOWS[-1]:
                        victims.add(frozenset(plan.truth.users | plan.truth.hosts))
                        if len(plan.stages) > 1:
                            gaps.add(tuple(round((b.at - a.at).total_seconds())
                                           for a, b in zip(plan.stages, plan.stages[1:])))
            if len(victims) < need:
                report.add(f"victims {tier} {kind}", f"tier {tier}, {kind}: only {len(victims)} distinct victim sets "
                                                     f"across {len(seeds)} seeds (need {need})")
            if tier > 1 and len(gaps) < need:
                report.add(f"gaps {tier} {kind}", f"tier {tier}, {kind}: only {len(gaps)} distinct stage-gap "
                                                  f"patterns across {len(seeds)} seeds (need {need})")
    if events and whole / events >= WHOLE_SECOND_LIMIT:
        report.add("whole seconds", f"{whole / events:.0%} of the family's events fall on a whole second "
                                    f"(the limit is {WHOLE_SECOND_LIMIT:.0%})")
    return report.lines()


def _play(world: World, plan: IncidentPlan) -> list[_Played]:
    records, procs = RecordCounter(), ProcessTable(world.seed)
    played = []
    for stage in plan.stages:
        sc = stage_context(world, CONTRACT_TZ, records, procs, plan, stage)
        played.append(_Played(stage, [e for g in stage.emit(sc, stage.at) for e in g.events], sc.marked))
    return played


def _shape(plan: IncidentPlan, played: list[_Played]) -> tuple:
    t = plan.truth
    truth = (t.family_id, t.title, t.expected_verdict, t.client, frozenset(t.users), frozenset(t.hosts),
             frozenset(t.external), t.initial_access, tuple(t.techniques), tuple(t.key_events), t.explanation,
             tuple(t.ideal_response), tuple(t.hints))
    stages = tuple((s.seq, s.at, s.name, s.techniques, s.entities) for s in plan.stages)
    return (plan.incident_id, plan.family_id, plan.is_twin, plan.client, plan.tier, plan.start, plan.latest_end,
            stages, truth, tuple(plan.intel), tuple(tuple(e.raw for e in p.events) for p in played))


def _check_plan(report: _Report, where: str, family: Family, world: World, plan: IncidentPlan,
                played: list[_Played], expected: dict) -> None:
    for name, value in {"family_id": family.family_id, **expected}.items():
        if getattr(plan, name) != value:
            report.add(f"plan.{name}", f"{where}: plan.{name} is {getattr(plan, name)!r}, not {value!r}")
    truth, tier, start, latest_end = plan.truth, plan.tier, plan.start, plan.latest_end
    if (truth.family_id, truth.client) != (plan.family_id, plan.client):
        report.add("truth ids", f"{where}: the truth names family {truth.family_id!r} and client {truth.client!r}, "
                                f"the plan {plan.family_id!r} and {plan.client!r}")
    stages = plan.stages
    if (tier == 1 and len(stages) != 1) or (tier == 2 and len(stages) < 3):
        need = "exactly 1 stage" if tier == 1 else "at least 3 stages"
        report.add(f"stages {tier}", f"{where}: tier {tier} needs {need}, the plan has {len(stages)}")
    times = [s.at for s in stages]
    if any(not start <= t <= latest_end for t in times) or any(b <= a for a, b in zip(times, times[1:])):
        report.add("stage times", f"{where}: stage times must increase strictly within [start, latest_end]")
    seqs = [s.seq for s in stages]
    if len(set(seqs)) != len(seqs) or seqs != sorted(seqs):
        report.add("seq", f"{where}: stage numbers {seqs} must be unique and in order")
    _check_truth(report, where, world, plan)
    for p in played:
        _check_stage(report, where, plan, p)


def _check_truth(report: _Report, where: str, world: World, plan: IncidentPlan) -> None:
    truth = plan.truth
    named = frozenset().union(*(s.entities for s in plan.stages))
    if named != truth.users | truth.hosts:
        report.add("entities", f"{where}: the stages name {sorted(named)}, the truth's users and hosts are "
                               f"{sorted(truth.users | truth.hosts)}")
    if not truth.users and not truth.hosts:
        report.add("no entities", f"{where}: the truth names no users or hosts")
    day = plan.start.astimezone(CONTRACT_TZ).date()
    people = {p.id: p for p in world.all_people()}
    hosts = {h.name: h for h in world.all_hosts()}
    for person_id in sorted(truth.users):
        person = people.get(person_id)
        if person is None:
            report.add("user missing", f"{where}: user {person_id} isn't in the world")
        elif person.client not in (plan.client, world.msp.key):  # the MSP's technicians act at every client
            report.add("user client", f"{where}: user {person_id} works for {person.client}, not {plan.client}")
        elif not person.employed_on(day):
            report.add("user employed", f"{where}: user {person_id} isn't employed on {day}")
    for name in sorted(truth.hosts):
        host = hosts.get(name)
        if host is None:
            report.add("host missing", f"{where}: host {name} isn't in the world")
        elif host.client != plan.client:
            report.add("host client", f"{where}: host {name} belongs to {host.client}, not {plan.client}")
        elif not host.logs_endpoint:
            report.add("host logs", f"{where}: host {name} logs no endpoint events")
    verdict = "benign" if plan.is_twin else "malicious"
    if truth.expected_verdict != verdict:
        report.add("verdict", f"{where}: expected_verdict is {truth.expected_verdict!r}, not {verdict!r}")
    for technique in [*truth.techniques, *(t for s in plan.stages for t in s.techniques)]:
        if technique in REPLACED:
            report.add(f"technique {technique}", f"{where}: MITRE replaced {technique!r} with {REPLACED[technique]}")
        elif technique not in TECHNIQUES:
            report.add(f"technique {technique}", f"{where}: {technique!r} isn't an ATT&CK technique ID this range "
                                                 "knows (siemsim/grading/data/attack_techniques.csv)")
    if plan.tier == 1 and len(truth.hints) != HINTS:
        report.add("hints", f"{where}: tier 1 needs {HINTS} hints, the truth has {len(truth.hints)}")
    if len(truth.ideal_response) < MIN_RESPONSES:
        report.add("response", f"{where}: ideal_response needs at least {MIN_RESPONSES} steps, "
                               f"has {len(truth.ideal_response)}")
    for entry in plan.intel:
        if entry.kind not in INTEL_KINDS or entry.verdict not in VERDICTS:
            report.add("intel", f"{where}: Intel entry {entry.indicator!r} has kind {entry.kind!r} and verdict "
                                f"{entry.verdict!r}")


def _check_stage(report: _Report, where: str, plan: IncidentPlan, played: _Played) -> None:
    name = played.stage.name
    if not played.events:
        report.add("no events", f"{where}: stage {name!r} emitted no events")
        return
    for event in played.events:
        problems = validate(event)
        if problems:
            report.add(f"invalid {event.sourcetype}",
                       f"{where}: stage {name!r} emitted an invalid {event.sourcetype} event: {problems[0]}")
        if not played.stage.at <= event.time <= plan.latest_end:
            report.add("event time", f"{where}: stage {name!r} has an event at {event.time.isoformat()}, outside "
                                     f"its stage time and latest_end")
        if event.client != plan.client:
            report.add("event client", f"{where}: stage {name!r} wrote an event for {event.client}, "
                                       f"not {plan.client}")
        for found in _giveaways(event, plan):
            report.add(f"giveaway {found.lower()}", f"{where}: raw text contains {found!r}")
    sources = {e.source for e in played.events}
    if len(sources) < MIN_SOURCES:
        report.add("sources", f"{where}: stage {name!r} writes to only {len(sources)} source ({sorted(sources)})")
    if not plan.is_twin and not played.marked:
        report.add("key events", f"{where}: stage {name!r} recorded no key event")
    if any(all(event is not e for e in played.events) for _, event in played.marked):
        report.add("stray key", f"{where}: stage {name!r} marked a key event it didn't emit")


def _giveaways(event: Event, plan: IncidentPlan) -> list[str]:
    """Words in the raw text that give the incident away. FortiGate's own field names (attack=, attackid=) are
    part of the format, so only its values count."""
    text = event.raw
    if event.sourcetype in FORTIGATE_SOURCETYPES.values():
        text = " ".join(str(value) for value in parse_fields(event).values())
    found = [m.group(0) for m in GIVEAWAYS.finditer(text)]
    for name in (plan.incident_id, plan.family_id):
        at = text.lower().find(name.lower())
        if at >= 0:
            found.append(text[at:at + len(name)])
    return found
