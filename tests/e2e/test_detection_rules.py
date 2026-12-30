"""Each bundled detection rule, checked the way the console checks it, raises an alert on its trigger fixture and
none on its near miss.

Each test sends its events at a random moment from mid-November to mid-December, before the baseline data a
long-lived dev Splunk holds, and picks people Splunk has no events for within the rule's lookback of that moment, so
one run never sees another run's events or the baseline's.
"""
import shutil
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

import pytest

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.db import Store
from siemsim.detections.rules import load_rules
from siemsim.detections.runner import DetectionRunner
from siemsim.formats.records import RecordCounter
from siemsim.grading.matching import IncidentMatcher
from tests.detections.fixtures import FIXTURES, NEAR_MISSES

pytestmark = pytest.mark.splunk
DETECTIONS = Path(__file__).resolve().parents[2] / "detections"
RULES = {rule.id: rule for rule in load_rules(DETECTIONS)[0]}
SPREAD_FROM, SPREAD_DAYS = datetime(2026, 11, 15, tzinfo=UTC), 30
CHECK_DELAY = timedelta(seconds=90)  # the runner searches up to a minute before each check


def quiet(search, people, first, last, lookback) -> bool:
    """Whether Splunk has no events naming these people within the rule's lookback of the fixture."""
    users = {entities["user"] for entities in people if "user" in entities}
    span = ((first - lookback).timestamp(), (last + lookback).timestamp())
    return not any(search.export(f'search index=* "{user}" | head 1', *span) for user in users)


def send(rule_id, hec, search, world, tz, *, near_miss=False):
    """Send the rule's fixture, and its near miss if asked, at a random moment; wait until Splunk can search it all.
    Returns t0, the last event's time, the entities an alert must carry and those none may carry."""
    rng, lookback = Random(), timedelta(minutes=RULES[rule_id].lookback_minutes)
    for _ in range(10):
        t0 = SPREAD_FROM + timedelta(seconds=rng.randrange(SPREAD_DAYS * 24 * 3600))
        ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), rng)
        groups, expected = FIXTURES[rule_id](ctx, world, t0)
        forbidden: list[dict] = []
        if near_miss:
            more, forbidden = NEAR_MISSES[rule_id](ctx, world, t0)
            groups = groups + more
        events = [e for g in groups for e in g.events]
        first, last = min(e.time for e in events), max(e.time for e in events)
        if not any(carries(expected, f) for f in forbidden) and quiet(search, [expected, *forbidden], first, last,
                                                                       lookback):
            break
    else:
        pytest.fail("ten tries found no moment when Splunk had no events for the fixture's people")
    hec.send(events)
    # Count by second, so other events in a fixture that spans days can't stand in for this one's.
    spl = f"| tstats count where index IN ({', '.join(sorted({e.index for e in events}))}) by _time span=1s" \
          " | eval second=floor(_time)"
    sent = Counter(int(e.time.timestamp()) for e in events)
    deadline = time.monotonic() + 90
    while True:
        found = {int(r["second"]): int(r["count"]) for r in
                 search.export(spl, int(first.timestamp()), int(last.timestamp()) + 1, max_rows=100_000)}
        missing = sum(max(0, n - found.get(second, 0)) for second, n in sent.items())
        if not missing:
            return t0, last, expected, forbidden
        assert time.monotonic() < deadline, f"Splunk hasn't indexed {missing} of the {len(events)} events"
        time.sleep(2)


def check(rule_id, at, search, world, tmp_path):
    """One check by the console's detection runner at `at`, with only this rule in its folder."""
    rules = tmp_path / "rules"
    rules.mkdir()
    shutil.copy(DETECTIONS / f"{rule_id}.toml", rules)
    store = Store(tmp_path / "sim.db")
    store.migrate()
    runner = DetectionRunner(rules, search, store, IncidentMatcher(store, world), "http://localhost:8000",
                             clock=lambda: at)
    runner.run_due()
    run = store.last_rule_runs()[rule_id]
    assert run.ok, f"{rule_id} failed: {run.error}"
    alerts = store.alerts()
    store.close()
    return alerts


def carries(entities, wanted):
    return all(entities.get(field) == value for field, value in wanted.items())


@pytest.mark.parametrize("rule_id", sorted(FIXTURES))
def test_rule_fires_on_its_fixture(rule_id, hec, search, world, tz, tmp_path):
    t0, last, expected, _ = send(rule_id, hec, search, world, tz)
    alerts = check(rule_id, last + CHECK_DELAY, search, world, tmp_path)
    assert [a for a in alerts if carries(a.entities, expected) and a.last_seen >= t0], \
        f"no alert carries {expected}; the alerts: {[a.entities for a in alerts]}"


@pytest.mark.parametrize("rule_id", sorted(NEAR_MISSES))
def test_rule_ignores_its_near_miss(rule_id, hec, search, world, tz, tmp_path):
    """The fixture goes along, so its alert shows the check saw the near miss's events too."""
    t0, last, expected, forbidden = send(rule_id, hec, search, world, tz, near_miss=True)
    alerts = check(rule_id, last + CHECK_DELAY, search, world, tmp_path)
    assert [a for a in alerts if carries(a.entities, expected) and a.last_seen >= t0], "the fixture raised no alert"
    assert [a.entities for a in alerts if any(carries(a.entities, f) for f in forbidden)] == []
