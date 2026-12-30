"""Score a closed case against the incident truth: verdict, scope, techniques, initial access and speed."""
from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from siemsim.db import AlertRecord, CaseRecord, IncidentRecord
from siemsim.engine.containment import ContainmentAction, covers
from siemsim.grading.attack_ids import parent
from siemsim.grading.normalize import normalize_host, normalize_user
from siemsim.world.build import World

VERDICT_MAX = 35
SCOPE_MAX = 20
TECHNIQUE_MAX = 10
INITIAL_ACCESS_MAX = 5
SPEED_MAX = 10
RESPONSE_MAX = 20
COLLATERAL_COST = 5   # points docked per containment of an entity the attacker never touched
HINT_COST = 5
FAST_MIN = 15.0   # minutes: at or under this, full speed marks
SLOW_MIN = 60.0   # minutes: at or over this, no speed marks
BENIGN_VERDICTS = ("benign_true_positive", "false_positive")


@dataclass(frozen=True)
class CaseGrade:
    incident_ids: list[str]
    verdict_correct: bool
    verdict_points: int
    scope_points: int
    hosts_found: int
    hosts_total: int
    users_found: int
    users_total: int
    technique_points: int
    initial_access_points: int
    speed_points: int
    stages_run_at_case: int   # k: stages that had run when the case was opened
    stages_total: int         # n: stages that ran by shift end
    hint_penalty: int
    total: int
    response_points: int = 0
    stages_neutralized: int = 0      # preventable stages a containment stopped in time
    stages_preventable: int = 0      # malicious stages the analyst could still have prevented
    collateral_actions: int = 0      # containments of entities the attacker never touched


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _ran_stages(incidents: Sequence[IncidentRecord]):
    """(incident, stage) for every stage that ran, across the case's incidents."""
    return [(inc, stage) for inc in incidents for stage in inc.stages if stage.status == "ran"]


def _speed(case: CaseRecord, incidents: Sequence[IncidentRecord], alerts: Sequence[AlertRecord],
           incident_ids: set[str]) -> tuple[int, int, int]:
    """Speed points, and the k/n the debrief reports. Multi-stage: by attack progress. Single-stage: by minutes
    from the later of the earliest linked alert's created_at and the incident's start. No ran stage or no alert:
    full marks."""
    ran = _ran_stages(incidents)
    n = len(ran)
    k = len([1 for _, stage in ran if stage.at <= case.created_at])
    if n == 0:
        return SPEED_MAX, k, n
    if n == 1:
        linked = [a for a in alerts if a.incident_id in incident_ids]
        if not linked:
            return SPEED_MAX, k, n
        # a lookalike alert that merges into the incident keeps its earlier first_seen/created_at, so clock from
        # the later of the earliest linked alert's created_at and the incident's start
        incident_start = ran[0][0].start_at
        start_point = max(min(a.created_at for a in linked), incident_start)
        minutes = (case.created_at - start_point).total_seconds() / 60.0
        points = _clamp(round(SPEED_MAX * (SLOW_MIN - minutes) / (SLOW_MIN - FAST_MIN)), 0, SPEED_MAX)
        return points, k, n
    return _clamp(round(SPEED_MAX * (n - k) / (n - 1)), 0, SPEED_MAX), k, n


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _earliest_action(inc: IncidentRecord, alerts: Sequence[AlertRecord]) -> datetime:
    """When the analyst could first have acted on this incident: the earliest linked alert's created_at, or the
    incident's start if nothing links to it."""
    linked = [a.created_at for a in alerts if a.incident_id == inc.id and a.created_at is not None]
    return min(linked) if linked else inc.start_at


def _response(incidents: Sequence[IncidentRecord], alerts: Sequence[AlertRecord],
              containments: Sequence[ContainmentAction]) -> tuple[int, int, int, int]:
    """Response points, and the neutralized / preventable / collateral counts the debrief reports. A stage is
    preventable if it ran (or was prevented) after the analyst could first act; neutralized if a host or account
    in it was contained in time, or the incident's C2 IP was blocked in time. Containing an entity the attacker
    never touched is collateral and docks points. No preventable stage: full marks — nothing was yours to stop."""
    conts = list(containments)
    malicious = [inc for inc in incidents if inc.truth.expected_verdict == "malicious"]
    attack_entities: set[str] = set()
    for inc in malicious:
        attack_entities |= set(inc.truth.users) | set(inc.truth.hosts) | set(inc.truth.external)
    collateral = len({c.entity for c in conts if c.entity not in attack_entities})

    preventable = neutralized = 0
    for inc in malicious:
        earliest = _earliest_action(inc, alerts)
        ext_ips = {e for e in inc.truth.external if _is_ip(e)}
        inc_conts = [c for c in conts if c.incident_id == inc.id]
        for stage in inc.stages:
            if stage.status not in ("ran", "prevented") or stage.at <= earliest:
                continue
            preventable += 1
            local = any(covers(c, stage) for c in inc_conts)
            net = any(c.entity in ext_ips and c.at <= stage.at for c in inc_conts)
            if local or net:
                neutralized += 1
    base = RESPONSE_MAX if preventable == 0 else round(RESPONSE_MAX * neutralized / preventable)
    return _clamp(base - COLLATERAL_COST * collateral, 0, RESPONSE_MAX), neutralized, preventable, collateral


def grade_case(case: CaseRecord, incidents: Sequence[IncidentRecord], alerts: Sequence[AlertRecord],
               world: World, containments: Sequence[ContainmentAction] = ()) -> CaseGrade:
    incidents = list(incidents)
    incident_ids = sorted(inc.id for inc in incidents)
    id_set = set(incident_ids)
    malicious = [inc for inc in incidents if inc.truth.expected_verdict == "malicious"]
    benign = not malicious

    verdict_correct = (case.verdict == "true_positive") if malicious else (case.verdict in BENIGN_VERDICTS)
    verdict_points = VERDICT_MAX if verdict_correct else 0

    ran = _ran_stages(incidents)
    truth_users: set[str] = set()
    truth_hosts: set[str] = set()
    truth_techniques: set[str] = set()
    for inc, stage in ran:
        truth_users |= {e for e in stage.entities if e in inc.truth.users}
        truth_hosts |= {e for e in stage.entities if e in inc.truth.hosts}
        truth_techniques |= set(stage.techniques)

    found_users = set()
    for value in case.scope_users:
        for inc in incidents:
            person = normalize_user(value, world, inc.client)
            if person:
                found_users.add(person)
    found_hosts = {h for h in (normalize_host(v, world) for v in case.scope_hosts) if h}
    users_found = len(truth_users & found_users)
    hosts_found = len(truth_hosts & found_hosts)
    users_total = len(truth_users)
    hosts_total = len(truth_hosts)

    case_parents = {parent(t) for t in case.techniques}
    matched_techniques = {t for t in truth_techniques if parent(t) in case_parents}
    truth_ia_parents = {parent(inc.truth.initial_access) for inc in malicious if inc.truth.initial_access}
    ia_match = bool(case.initial_access) and parent(case.initial_access or "") in truth_ia_parents

    if benign and verdict_correct:
        scope_points, technique_points, initial_access_points = SCOPE_MAX, TECHNIQUE_MAX, INITIAL_ACCESS_MAX
        users_found, hosts_found = users_total, hosts_total
    else:
        scope_total = users_total + hosts_total
        scope_points = round(SCOPE_MAX * (users_found + hosts_found) / scope_total) if scope_total else 0
        technique_points = round(TECHNIQUE_MAX * len(matched_techniques) / len(truth_techniques)) \
            if truth_techniques else 0
        initial_access_points = INITIAL_ACCESS_MAX if ia_match else 0

    speed_points, k, n = _speed(case, incidents, alerts, id_set)
    response_points, neutralized, preventable, collateral = _response(incidents, alerts, containments)
    hint_penalty = HINT_COST * case.hints_used
    total = _clamp(verdict_points + scope_points + technique_points + initial_access_points + speed_points
                   + response_points - hint_penalty, 0, 100)

    return CaseGrade(incident_ids, verdict_correct, verdict_points, scope_points, hosts_found, hosts_total,
                     users_found, users_total, technique_points, initial_access_points, speed_points, k, n,
                     hint_penalty, total, response_points=response_points, stages_neutralized=neutralized,
                     stages_preventable=preventable, collateral_actions=collateral)
