"""Containment, driven through the real IncidentRunner, keeps a later stage out of Splunk.

The analyst isolates a server after its first stage has run; the runner then suppresses that incident's remaining
stages, so they never reach the index — while an uncontained control incident's later stages do. Both incidents play
at a quiet October 2026 moment (as the family e2e does) so no other run's data stands in for theirs.

Needs the dev Splunk stack (the SIEMSIM_E2E_* env vars); it skips when they are unset.
"""
from datetime import UTC, datetime, timedelta
from random import Random

import pytest

from siemsim.actions.context import ProcessTable
from siemsim.engine.family import plan_incident
from siemsim.engine.registry import load_builtin_families
from siemsim.engine.runner import IncidentRunner
from siemsim.formats.records import RecordCounter
from siemsim.timeutil import TimeWindow
from tests.e2e.conftest import wait_indexed

pytestmark = pytest.mark.splunk
SPREAD_FROM, SPREAD_DAYS = datetime(2026, 10, 1, tzinfo=UTC), 30
WINDOW = timedelta(minutes=75)   # the contract's longer window
APART = timedelta(minutes=45)    # more than the matcher's 30 minutes, so the two incidents never merge
MARGIN = timedelta(hours=1)


def _exposed_service():
    """A family whose tier-2 incident runs three stages on a single server, so isolating that host suppresses the
    stages that have not emitted yet."""
    return next(f for f in load_builtin_families() if f.family_id == "exposed_service")


def _terms(world, plan):
    people = {p.id: p for p in world.all_people()}
    return {people[u].upn for u in plan.truth.users if u in people} | set(plan.truth.hosts) | set(plan.truth.external)


def _quiet(search, world, plans):
    """Whether Splunk holds nothing for the incidents' people, hosts and addresses within an hour of them."""
    terms = sorted({t for plan in plans for t in _terms(world, plan)})
    first = min(p.start for p in plans) - MARGIN
    last = max(p.latest_end for p in plans) + MARGIN
    spl = "search index=* (" + " OR ".join(f'"{t}"' for t in terms) + ") | head 1"
    return not search.export(spl, first.timestamp(), last.timestamp())


def _count(search, term, lo, hi):
    rows = search.export(f'search index=* "{term}" | stats count', lo.timestamp(), hi.timestamp())
    return int(rows[0]["count"]) if rows else 0


def _host(plan, stage):
    return next(e for e in stage.entities if e in plan.truth.hosts)


def test_containment_keeps_a_later_stage_out_of_splunk(hec, search, store, world, tz):
    family = _exposed_service()
    rng = Random()
    for _ in range(10):
        a = SPREAD_FROM + timedelta(seconds=rng.randrange(SPREAD_DAYS * 24 * 3600))
        contained = plan_incident(family, world, rng.randrange(2**31), a, a + WINDOW, 2, False,
                                  f"e2e-contain-{rng.getrandbits(32):08x}")
        b = contained.latest_end + APART
        control = plan_incident(family, world, rng.randrange(2**31), b, b + WINDOW, 2, False,
                                f"e2e-control-{rng.getrandbits(32):08x}")
        if len(contained.stages) >= 3 and len(control.stages) >= 3 and _quiet(search, world, (contained, control)):
            break
    else:
        pytest.fail("ten tries found no quiet pair of three-stage incidents")

    runner = IncidentRunner(world, store, tz, RecordCounter(), ProcessTable(world.seed), clock=lambda: contained.start)
    runner.activate([contained, control], 1)

    host = _host(contained, contained.stages[0])
    between = contained.stages[0].at + (contained.stages[1].at - contained.stages[0].at) / 2
    runner.contain(contained.incident_id, host, "host", "isolate_host", between)  # after stage 1, before stage 2

    lo = contained.start - timedelta(minutes=1)
    hi = control.latest_end + timedelta(minutes=1)
    groups = runner.due(TimeWindow(lo, hi))              # one window over both incidents' whole span
    events = [e for group in groups for e in group.events]
    hec.send(events)
    runner.sent(groups)
    wait_indexed(search, events)                         # everything the runner emitted is now searchable

    contained_end = contained.latest_end + timedelta(minutes=1)
    assert _count(search, host, lo, between) > 0                 # stage 1, before the action, landed
    assert _count(search, host, between, contained_end) == 0     # the later stages never reached Splunk

    ctrl_host = _host(control, control.stages[-1])
    ctrl_after = control.stages[0].at + (control.stages[1].at - control.stages[0].at) / 2
    assert _count(search, ctrl_host, ctrl_after, hi) > 0         # the uncontained control's later stages did land

    statuses = {s.seq: s.status for s in store.incident(contained.incident_id).stages}
    assert statuses == {1: "ran", 2: "prevented", 3: "prevented"}
