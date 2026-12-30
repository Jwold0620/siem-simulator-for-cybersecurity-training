from datetime import datetime, timedelta, timezone

import pytest

from siemsim.engine.family import IncidentPlan, IncidentTruth, PlannedStage
from siemsim.grading.matching import IncidentMatcher

T = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
MIN = timedelta(minutes=1)
SECOND = timedelta(seconds=1)


@pytest.fixture
def shift_id(store):
    return store.create_shift(T - 10 * MIN, T + 110 * MIN, 1, 120)


def put(store, shift_id, incident_id, client, start, end, users=(), hosts=(), external=(), stage_at=None):
    truth = IncidentTruth("fam", "Test incident", "malicious", client, set(users), set(hosts), set(external))
    stages = [PlannedStage(1, stage_at, "later", ("T1033",), frozenset(users), lambda sc, at: [])] if stage_at else []
    store.add_incident(IncidentPlan(incident_id, "fam", False, client, 1, 7, start, end, stages, truth, []), shift_id)


def test_matcher_respects_client_and_time_window(store, world, shift_id):
    p = world.client("mfg").people[0]
    put(store, shift_id, "inc-a", "mfg", T, T + 60 * MIN, users={p.id}, hosts={"MFG-FS01"})
    m = IncidentMatcher(store, world)
    assert m.match("mfg", {"user": p.sam}, T) == "inc-a"
    assert m.match("law", {"user": p.sam}, T) is None
    assert m.match("mfg", {"user": p.sam}, T - 5 * MIN) == "inc-a"
    assert m.match("mfg", {"user": p.sam}, T - 5 * MIN - SECOND) is None
    assert m.match("mfg", {"user": p.sam}, T + 90 * MIN) == "inc-a"
    assert m.match("mfg", {"user": p.sam}, T + 90 * MIN + SECOND) is None
    assert m.match("mfg", {"user": "someone-else", "dest": "MFG-DC01"}, T) is None


def test_matcher_normalizes_every_kind_of_entity(store, world, shift_id):
    p = world.client("mfg").people[0]
    put(store, shift_id, "inc-a", "mfg", T, T + 60 * MIN, users={p.id}, hosts={"MFG-FS01"},
        external={"203.0.113.9", "Login-Example.com"})
    m = IncidentMatcher(store, world)
    for entities in ({"user": f"IRONVALE\\{p.sam.upper()}"}, {"dest": "mfg-fs01.corp.ironvale.com"},
                     {"src": world.host("MFG-FS01").ip}, {"src_ip": " 203.0.113.9"}, {"domain": "LOGIN-EXAMPLE.com."}):
        assert m.match("mfg", entities, T + MIN) == "inc-a", entities


def test_matcher_prefers_the_incident_sharing_most_entities(store, world, shift_id):
    p = world.client("mfg").people[0]
    put(store, shift_id, "inc-a", "mfg", T, T + 60 * MIN, users={p.id}, hosts={"MFG-FS01"})
    put(store, shift_id, "inc-b", "mfg", T + 20 * MIN, T + 80 * MIN, users={p.id})
    m = IncidentMatcher(store, world)
    assert m.match("mfg", {"user": p.sam, "dest": "MFG-FS01"}, T + 19 * MIN) == "inc-a"  # though inc-b is nearer
    assert m.match("mfg", {"user": p.sam}, T + 2 * MIN) == "inc-a"  # a tie goes to the nearest start
    assert m.match("mfg", {"user": p.sam}, T + 19 * MIN) == "inc-b"


def test_matcher_follows_pauses_and_activity_that_ran_into_an_incident(store, world, shift_id):
    p = world.client("mfg").people[0]
    put(store, shift_id, "inc-a", "mfg", T, T + 60 * MIN, users={p.id}, stage_at=T + 40 * MIN)
    m = IncidentMatcher(store, world)
    late = T + 100 * MIN
    assert m.match("mfg", {"user": p.sam}, late) is None
    store.move_planned(T + 30 * MIN, 20 * MIN)  # a 20-minute pause moves the incident's end
    assert m.match("mfg", {"user": p.sam}, late) == "inc-a"
    assert m.match("mfg", {"user": p.sam}, T - 40 * MIN) is None
    assert m.match("mfg", {"user": p.sam}, T - 40 * MIN, last_seen=T + 2 * MIN) == "inc-a"
