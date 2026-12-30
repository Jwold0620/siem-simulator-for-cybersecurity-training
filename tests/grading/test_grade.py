"""grade_case scores a closed case against the incident truth (spec §7.9)."""
from datetime import date, datetime, timedelta, timezone

import pytest

from siemsim.db import AlertRecord, CaseRecord, IncidentRecord, StageRecord
from siemsim.engine.containment import ContainmentAction
from siemsim.engine.family import IncidentTruth
from siemsim.grading.grade import (COLLATERAL_COST, INITIAL_ACCESS_MAX, RESPONSE_MAX, SCOPE_MAX, SPEED_MAX,
                                   TECHNIQUE_MAX, VERDICT_MAX, grade_case)
from siemsim.world.build import build_world

UTC = timezone.utc
START = datetime(2026, 12, 9, 16, 0, tzinfo=UTC)
STAGE_AT = datetime(2026, 12, 9, 16, 30, tzinfo=UTC)
CASE_AT = datetime(2026, 12, 9, 17, 0, tzinfo=UTC)
END = datetime(2026, 12, 9, 18, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def world():
    return build_world(1234, date(2026, 12, 1))


def _truth(*, twin=False, users=(), hosts=(), external=(), initial_access="T1078.004", techniques=()):
    return IncidentTruth(
        family_id="phish_endpoint", title="Suspected intrusion", expected_verdict="benign" if twin else "malicious",
        client="mfg", users=set(users), hosts=set(hosts), external=set(external), initial_access=initial_access,
        techniques=list(techniques), explanation="Encoded PowerShell from a phishing attachment.",
        ideal_response=["Isolate the host", "Reset the account"], hints=["Look at the parent process",
        "Check outbound 443", "Pivot to the second host"])


def _incident(truth, stages, *, inc_id="inc-1", twin=False):
    return IncidentRecord(inc_id, 1, "phish_endpoint", twin, "mfg", 2, 0, START, END, END, "ended", truth, stages)


def _case(**kw):
    return CaseRecord(
        1, "A case", 1, kw.get("created", CASE_AT), kw.get("created", CASE_AT), kw.get("verdict", "true_positive"),
        kw.get("initial_access", ""), "objectives", "", kw.get("hints_used", 0), list(kw.get("alert_ids", [])),
        list(kw.get("scope_users", [])), list(kw.get("scope_hosts", [])), list(kw.get("techniques", [])), [])


def _alert(first_seen, *, incident_id="inc-1"):
    return AlertRecord(1, "ps_encoded_command", "high", "mfg", "Encoded PowerShell", {}, first_seen, first_seen, 1,
                       "search", 0.0, 0.0, "http://x", "triaged", incident_id, 1, first_seen)


def _single_stage():
    return [StageRecord(1, STAGE_AT, "foothold", "ran", ("T1110.003", "T1078.004"),
                        frozenset({"mfg-0061", "MFG-WS0001", "MFG-FS01"}))]


def test_true_positive_full_marks(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    case = _case(verdict="true_positive", scope_users=["IRONVALE\\jzimmerman"],
                 scope_hosts=["MFG-WS0001.corp.ironvale.com", "MFG-FS01"], techniques=["T1110", "T1078"],
                 initial_access="T1078")
    grade = grade_case(case, [_incident(truth, _single_stage())], [_alert(CASE_AT - timedelta(minutes=10))], world)
    assert grade.total == 100


def test_missing_host_reduces_scope(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    case = _case(scope_users=["IRONVALE\\jzimmerman"], scope_hosts=["MFG-WS0001"])
    grade = grade_case(case, [_incident(truth, _single_stage())], [_alert(CASE_AT - timedelta(minutes=10))], world)
    assert grade.scope_points == 13   # rebalanced SCOPE_MAX=20: round(20 * 2/3)


def test_false_positive_without_incident_is_correct(world):
    grade = grade_case(_case(verdict="false_positive"), [], [], world)
    assert grade.total == 100


def test_twin_accepts_benign_or_false_positive(world):
    truth = _truth(twin=True, users=["mfg-0061"], hosts=["MFG-WS0001"])
    incident = _incident(truth, _single_stage(), twin=True)
    for verdict in ("benign_true_positive", "false_positive"):
        grade = grade_case(_case(verdict=verdict), [incident], [], world)
        assert grade.verdict_correct


def test_malicious_marked_false_positive_scores_low(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    grade = grade_case(_case(verdict="false_positive"), [_incident(truth, _single_stage())], [], world)
    assert grade.verdict_points == 0
    assert grade.total <= 50


def test_hint_penalty(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001"])
    grade = grade_case(_case(hints_used=2), [_incident(truth, _single_stage())], [], world)
    assert grade.hint_penalty == 10


def test_speed_points_linear_single_stage(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    grade = grade_case(_case(), [_incident(truth, _single_stage())],
                       [_alert(CASE_AT - timedelta(minutes=37.5))], world)
    assert grade.speed_points == 5


def test_speed_by_attack_progress(world):
    stages = [
        StageRecord(1, START, "s1", "ran", ("T1566.001",), frozenset({"MFG-WS0001"})),
        StageRecord(2, START + timedelta(minutes=10), "s2", "ran", ("T1059.001",), frozenset({"MFG-WS0001"})),
        StageRecord(3, CASE_AT + timedelta(minutes=10), "s3", "ran", ("T1003.001",), frozenset({"MFG-WS0001"})),
        StageRecord(4, CASE_AT + timedelta(minutes=20), "s4", "ran", ("T1021.002",), frozenset({"MFG-FS01"})),
    ]
    truth = _truth(hosts=["MFG-WS0001", "MFG-FS01"])
    grade = grade_case(_case(), [_incident(truth, stages)], [_alert(START)], world)
    assert grade.stages_run_at_case == 2 and grade.stages_total == 4
    assert grade.speed_points == 7


def test_grade_counts_only_ran_stages(world):
    stages = [
        StageRecord(1, STAGE_AT, "s1", "ran", ("T1566.001",), frozenset({"MFG-WS0001"})),
        StageRecord(2, END, "s2", "skipped", ("T1021.002",), frozenset({"MFG-FS01"})),
    ]
    truth = _truth(hosts=["MFG-WS0001", "MFG-FS01"])
    grade = grade_case(_case(), [_incident(truth, stages)], [_alert(START)], world)
    assert grade.hosts_total == 1


def test_case_found_by_hunting_gets_full_speed(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001"])
    grade = grade_case(_case(), [_incident(truth, _single_stage())], [], world)
    assert grade.speed_points == 10


def test_single_stage_speed_clocks_from_later_of_alert_created_and_incident_start(world):
    """A lookalike alert that merges into an incident keeps its earlier first_seen; speed must be clocked from the
    later of the alert's created_at and the incident's start_at, not from that stale first_seen (ledger ruling)."""
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    stale = START - timedelta(minutes=30)     # the merged lookalike's first_seen, before the incident even started
    raised = START + timedelta(minutes=50)    # when the alert was actually raised (its created_at)
    alert = AlertRecord(1, "ps_encoded_command", "high", "mfg", "Encoded PowerShell", {}, stale, stale, 1,
                        "search", 0.0, 0.0, "http://x", "triaged", "inc-1", 1, raised)
    case = _case(created=START + timedelta(minutes=60))   # 10 minutes after the alert was raised
    grade = grade_case(case, [_incident(truth, _single_stage())], [alert], world)
    assert grade.speed_points == 10


# --- response grading (Phase 2) -------------------------------------------------------------------------------
STAGE2_AT = START + timedelta(minutes=70)   # 17:10, a stage the analyst could still have prevented


def _two_stage():
    return [
        StageRecord(1, START, "foothold", "ran", ("T1566.001",), frozenset({"MFG-WS0001", "mfg-0061"})),
        StageRecord(2, STAGE2_AT, "spread", "ran", ("T1021.002",), frozenset({"MFG-FS01"})),
    ]


def _c(entity, kind, action, at, *, incident_id="inc-1"):
    return ContainmentAction(incident_id, entity, kind, action, at)


def test_rebalanced_maxes_still_total_100():
    assert VERDICT_MAX + SCOPE_MAX + TECHNIQUE_MAX + INITIAL_ACCESS_MAX + SPEED_MAX + RESPONSE_MAX == 100


def test_response_full_when_every_preventable_stage_is_contained(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    conts = [_c("MFG-FS01", "host", "isolate_host", STAGE2_AT - timedelta(minutes=1))]
    grade = grade_case(_case(), [_incident(truth, _two_stage())], [_alert(START)], world, containments=conts)
    assert grade.stages_preventable == 1 and grade.stages_neutralized == 1
    assert grade.response_points == RESPONSE_MAX


def test_late_containment_earns_no_response(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    conts = [_c("MFG-FS01", "host", "isolate_host", STAGE2_AT + timedelta(minutes=1))]
    grade = grade_case(_case(), [_incident(truth, _two_stage())], [_alert(START)], world, containments=conts)
    assert grade.stages_neutralized == 0 and grade.response_points == 0


def test_containing_a_clean_entity_is_collateral(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"])
    conts = [_c("MFG-FS01", "host", "isolate_host", STAGE2_AT - timedelta(minutes=1)),
             _c("CLEAN-PC", "host", "isolate_host", STAGE2_AT - timedelta(minutes=1))]
    grade = grade_case(_case(), [_incident(truth, _two_stage())], [_alert(START)], world, containments=conts)
    assert grade.collateral_actions == 1
    assert grade.response_points == RESPONSE_MAX - COLLATERAL_COST   # full credit, docked once for the clean host


def test_blocking_the_c2_ip_in_time_neutralizes_the_later_stage(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001", "MFG-FS01"], external=["203.0.113.9"])
    conts = [_c("203.0.113.9", "ip", "block_ip", STAGE2_AT - timedelta(minutes=1))]
    grade = grade_case(_case(), [_incident(truth, _two_stage())], [_alert(START)], world, containments=conts)
    assert grade.stages_neutralized == 1 and grade.response_points == RESPONSE_MAX
    assert grade.collateral_actions == 0


def test_benign_incident_full_response_unless_contained(world):
    truth = _truth(twin=True, users=["mfg-0061"], hosts=["MFG-WS0001"])
    incident = _incident(truth, _single_stage(), twin=True)
    clean = grade_case(_case(verdict="benign_true_positive"), [incident], [], world)
    assert clean.response_points == RESPONSE_MAX
    conts = [_c("MFG-WS0001", "host", "isolate_host", STAGE_AT)]
    noisy = grade_case(_case(verdict="benign_true_positive"), [incident], [], world, containments=conts)
    assert noisy.collateral_actions == 1 and noisy.response_points == RESPONSE_MAX - COLLATERAL_COST


def test_domain_in_external_is_not_a_blockable_target(world):
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001"], external=["evil.example.com"])
    conts = [_c("evil.example.com", "ip", "block_ip", START)]
    grade = grade_case(_case(), [_incident(truth, _single_stage())], [_alert(START)], world, containments=conts)
    assert grade.collateral_actions == 0   # a domain the attacker used is not collateral, even via block_ip


def test_collateral_counts_distinct_entities_across_incidents(world):
    """The console records one action against each of a case's incidents; the same clean entity contained twice,
    once per incident, is one collateral mistake, not two."""
    truth = _truth(users=["mfg-0061"], hosts=["MFG-WS0001"])
    inc_a = _incident(truth, _single_stage(), inc_id="inc-a")
    inc_b = _incident(truth, _single_stage(), inc_id="inc-b")
    conts = [_c("CLEAN-PC", "host", "isolate_host", STAGE_AT, incident_id="inc-a"),
             _c("CLEAN-PC", "host", "isolate_host", STAGE_AT, incident_id="inc-b")]
    grade = grade_case(_case(), [inc_a, inc_b], [], world, containments=conts)
    assert grade.collateral_actions == 1
