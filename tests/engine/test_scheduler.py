from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.engine.scheduler import INCIDENTS_PER_HOUR, REAL_SHARE, ShiftSpec, plan_shift
from tests.engine.dummy import DummyFamily

SHIFT = datetime(2026, 12, 9, 15, 0, tzinfo=timezone.utc)  # 09:00 in Chicago
SHAPES = ((60, 1), (90, 1), (120, 1), (60, 2), (90, 2), (120, 2))


def spec(length=90, tier=1, seed=7):
    return ShiftSpec(SHIFT, length, tier, seed)


def shape(plan):
    return (plan.incident_id, plan.family_id, plan.is_twin, plan.client, plan.tier, plan.plan_seed, plan.start,
            plan.latest_end, [(s.seq, s.at, s.name, s.entities) for s in plan.stages],
            plan.truth.users, plan.truth.hosts)


def test_incident_counts(world):
    assert INCIDENTS_PER_HOUR == {1: 2.0, 2: 1.5} and REAL_SHARE == {1: 0.5, 2: 0.6}
    assert len(plan_shift(world, spec(90, 1), [DummyFamily()])) == 3
    assert len(plan_shift(world, spec(120, 2), [DummyFamily()])) == 3
    assert len(plan_shift(world, spec(60, 1), [DummyFamily()])) == 2
    assert len(plan_shift(world, spec(60, 2), [DummyFamily()])) == 2


def test_at_least_one_real_incident(world):
    twins = 0
    for seed in range(50):
        plans = plan_shift(world, spec(60, 1, seed), [DummyFamily()])
        assert any(not p.is_twin for p in plans)
        twins += sum(p.is_twin for p in plans)
    assert 25 <= twins <= 60  # and about half the rest are twins


def test_incident_starts_within_bounds(world):
    starts = []
    for seed in range(20):
        for length, tier in SHAPES:
            s = spec(length, tier, seed)
            plans = plan_shift(world, s, [DummyFamily()])
            assert [p.start for p in plans] == sorted(p.start for p in plans)  # in start order
            for p in plans:
                assert SHIFT + timedelta(minutes=5) <= p.start <= SHIFT + timedelta(minutes=length - 25)
                assert p.latest_end == SHIFT + timedelta(minutes=length - 10) and p.tier == tier
                starts.append((p.start - SHIFT).total_seconds())
    assert min(starts) < 600 and max(starts) > 5000  # spread over the whole range
    assert sum(s != int(s) for s in starts) > 0.9 * len(starts)  # not on whole seconds


def test_first_offset_places_first_incident(world):
    plans = plan_shift(world, spec(), [DummyFamily()], first_offset=timedelta(seconds=60))
    assert plans[0].start == SHIFT + timedelta(seconds=60)
    assert all(SHIFT + timedelta(minutes=5) <= p.start for p in plans[1:])
    with pytest.raises(ValueError, match="first_offset"):
        plan_shift(world, spec(60), [DummyFamily()], first_offset=timedelta(minutes=36))


def test_plans_finish_before_shift_end(world):
    for seed in range(20):
        for length, tier in SHAPES:
            for p in plan_shift(world, spec(length, tier, seed), [DummyFamily()]):
                assert max(st.at for st in p.stages) <= SHIFT + timedelta(minutes=length - 10)


def test_at_most_two_incidents_per_client(world):
    families = [DummyFamily(family_id="only_mfg", client="mfg"), DummyFamily(family_id="anywhere")]
    for seed in range(40):
        plans = plan_shift(world, spec(120, 1, seed), families)
        assert len(plans) == 4 and max(Counter(p.client for p in plans).values()) <= 2


def test_plan_shift_says_when_clients_run_out(world):
    with pytest.raises(RuntimeError, match="at most 2 incidents per client"):
        plan_shift(world, spec(120, 1), [DummyFamily(client="mfg")])


def test_plan_shift_deterministic(world):
    first = plan_shift(world, spec(seed=0x2B), [DummyFamily()])
    assert [shape(p) for p in first] == [shape(p) for p in plan_shift(world, spec(seed=0x2B), [DummyFamily()])]
    assert [shape(p) for p in first] != [shape(p) for p in plan_shift(world, spec(seed=0x2C), [DummyFamily()])]
    assert [p.incident_id for p in first] == ["inc-2b-0", "inc-2b-1", "inc-2b-2"]
    assert len({p.plan_seed for p in first}) == 3


def test_plan_shift_uses_families_for_the_tier(world):
    families = [DummyFamily(family_id="triage", tiers=frozenset({1})),
                DummyFamily(family_id="investigation", tiers=frozenset({2}))]
    for seed in range(10):
        assert {p.family_id for p in plan_shift(world, spec(120, 2, seed), families)} == {"investigation"}
    with pytest.raises(ValueError, match="tier 2"):
        plan_shift(world, spec(90, 2), families[:1])


def test_plan_shift_checks_the_spec(world):
    for bad, message in ((ShiftSpec(SHIFT, 45, 1, 1), "60, 90 or 120 minutes"),
                         (ShiftSpec(SHIFT, 90, 3, 1), "isn't a shift tier"),
                         (ShiftSpec(SHIFT.replace(tzinfo=None), 90, 1, 1), "time zone")):
        with pytest.raises(ValueError, match=message):
            plan_shift(world, bad, [DummyFamily(tiers=frozenset({1, 2, 3}))])
