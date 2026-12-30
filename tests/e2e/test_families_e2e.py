"""Each built-in family, played for real and as its twin at tier 2, raises alerts through the bundled rules that the
matcher links to each incident, and the two share at least one rule: from the alert queue, the twin looks like the
real thing.

The incidents play at a random moment in October 2026, before the rule tests' month and the baseline a long-lived dev
Splunk holds, at a moment when Splunk has nothing for their people and addresses, so one run never sees another's.
"""
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.detections.runner import DetectionRunner
from siemsim.engine.family import IncidentPlan, plan_incident, stage_context
from siemsim.engine.registry import load_builtin_families
from siemsim.formats.records import RecordCounter
from siemsim.grading.matching import IncidentMatcher
from tests.e2e.conftest import wait_indexed

pytestmark = pytest.mark.splunk
DETECTIONS = Path(__file__).resolve().parents[2] / "detections"
SPREAD_FROM, SPREAD_DAYS = datetime(2026, 10, 1, tzinfo=UTC), 30
WINDOW = timedelta(minutes=75)  # the contract's longer window
APART = timedelta(minutes=45)  # more than the matcher's 30 minutes after an incident's end
STEP = timedelta(minutes=5)  # the rules' shortest schedule
LAG = timedelta(seconds=60)  # the runner's default: each check searches up to a minute before it
MARGIN = timedelta(hours=1)


def play(family, world, tz, start: datetime, twin: bool, rng: Random) -> tuple[IncidentPlan, list]:
    incident_id = f"e2e-{rng.getrandbits(32):08x}-{'twin' if twin else 'real'}"
    plan = plan_incident(family, world, rng.randrange(2**31), start, start + WINDOW, 2, twin, incident_id)
    records, procs = RecordCounter(), ProcessTable(world.seed)
    events = [e for stage in plan.stages
              for g in stage.emit(stage_context(world, tz, records, procs, plan, stage), stage.at) for e in g.events]
    return plan, events


def quiet(search, world, plans, events) -> bool:
    """Whether Splunk has nothing for the incidents' people, hosts and addresses within an hour of them."""
    people = {p.id: p for p in world.all_people()}
    terms = sorted({people[u].upn for plan in plans for u in plan.truth.users}
                   | {h for plan in plans for h in plan.truth.hosts}
                   | {x for plan in plans for x in plan.truth.external})
    first, last = min(e.time for e in events) - MARGIN, max(e.time for e in events) + MARGIN
    spl = "search index=* (" + " OR ".join(f'"{t}"' for t in terms) + ") | head 1"
    return not search.export(spl, first.timestamp(), last.timestamp())


@pytest.mark.parametrize("family", load_builtin_families(), ids=lambda f: f.family_id)
def test_family_and_twin_trip_shared_detections(family, hec, search, store, world, tz):
    rng = Random()
    for _ in range(10):
        start = SPREAD_FROM + timedelta(seconds=rng.randrange(SPREAD_DAYS * 24 * 3600))
        real, real_events = play(family, world, tz, start, False, rng)
        twin, twin_events = play(family, world, tz, real.latest_end + APART, True, rng)
        events = real_events + twin_events
        if quiet(search, world, (real, twin), events):
            break
    else:
        pytest.fail("ten tries found no moment when Splunk had nothing for the incidents' people")
    store.add_incident(real, 1)
    store.add_incident(twin, 1)
    hec.send(events)
    wait_indexed(search, events)

    now = [start]
    runner = DetectionRunner(DETECTIONS, search, store, IncidentMatcher(store, world), "http://localhost:8000",
                             clock=lambda: now[0], lag_seconds=int(LAG.total_seconds()))
    for played in (real_events, twin_events):  # each check as the console runs it, through each incident's span
        now[0] = min(e.time for e in played) + LAG
        while now[0] - LAG <= max(e.time for e in played) + STEP:
            runner.run_due()
            now[0] += STEP
    failed = {rule: run.error for rule, run in store.last_rule_runs().items() if not run.ok}
    assert failed == {}

    alerts = store.alerts()
    linked = {plan.incident_id: {a.rule_id for a in alerts if a.incident_id == plan.incident_id}
              for plan in (real, twin)}
    seen = sorted(f"{a.rule_id} {a.entities} -> {a.incident_id}" for a in alerts)
    assert linked[real.incident_id], f"no alert links to the real incident; the alerts: {seen}"
    assert linked[twin.incident_id], f"no alert links to the twin; the alerts: {seen}"
    assert linked[real.incident_id] & linked[twin.incident_id], linked
