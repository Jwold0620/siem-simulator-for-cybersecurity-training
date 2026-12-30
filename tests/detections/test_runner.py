import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from siemsim.db import AlertRecord
from siemsim.detections.runner import DetectionRunner
from siemsim.engine.family import IncidentPlan, IncidentTruth
from siemsim.grading.matching import IncidentMatcher
from siemsim.splunk.search import SplunkSearchError, search_link

NOW = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
MIN = timedelta(minutes=1)
LAG = timedelta(seconds=60)
WEB = "http://127.0.0.1:8000"
SPL = "index=wineventlog EventCode=4625 | stats min(_time) AS first_seen, max(_time) AS last_seen by client, user, dest"
OTHER_SPL = "index=o365 | stats min(_time) AS first_seen, max(_time) AS last_seen by client, user, dest"


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class FakeSearch:
    """Answers each search with canned rows, or raises the error set for it; notes every call."""

    def __init__(self):
        self.rows, self.errors, self.calls = {}, {}, []

    def export(self, spl, earliest, latest, max_rows=200):
        self.calls.append((spl, earliest, latest, max_rows))
        if spl in self.errors:
            raise self.errors[spl]
        return [dict(r) for r in self.rows.get(spl, [])][:max_rows]


@pytest.fixture
def rules_dir(tmp_path):
    folder = tmp_path / "detections"
    folder.mkdir()
    return folder


def add_rule(rules_dir, rule_id, spl, *, name=None, severity="high", schedule=5, lookback=20,
             entity_fields=("user", "dest")):
    fields = ", ".join(f'"{f}"' for f in entity_fields)
    (rules_dir / f"{rule_id}.toml").write_text(
        f'id = "{rule_id}"\nname = "{name or rule_id}"\nseverity = "{severity}"\nschedule_minutes = {schedule}\n'
        f'lookback_minutes = {lookback}\nmitre = ["T1110"]\ndescription = "A test rule."\n'
        f"entity_fields = [{fields}]\nspl = '''{spl}'''\n", encoding="utf-8")


def make_runner(rules_dir, store, world, search, clock=None, **options):
    return DetectionRunner(rules_dir, search, store, IncidentMatcher(store, world), WEB, clock=clock or Clock(NOW),
                           **options)


def row(client="mfg", first=NOW - 10 * MIN, last=NOW - 8 * MIN, **entities):
    return {"client": client, "first_seen": f"{first.timestamp():.3f}", "last_seen": str(int(last.timestamp())),
            **entities}


def put_incident(store, world, incident_id, start, end, users=(), hosts=()):
    shift = store.active_shift() or store.shift(store.create_shift(NOW - 60 * MIN, NOW + 120 * MIN, 1, 120))
    truth = IncidentTruth("fam", "Test incident", "malicious", "mfg", set(users), set(hosts))
    store.add_incident(IncidentPlan(incident_id, "fam", False, "mfg", 1, 7, start, end, [], truth, []), shift.id)


def test_runner_creates_alert_with_link_and_match(store, world, rules_dir):
    p = world.client("mfg").people[0]
    put_incident(store, world, "inc-1", NOW - 30 * MIN, NOW + 30 * MIN, users={p.id}, hosts={"MFG-FS01"})
    add_rule(rules_dir, "failed_logons", SPL, name="Many failed logons", lookback=20)
    search = FakeSearch()
    search.rows[SPL] = [row(user=f"IRONVALE\\{p.sam}", dest="mfg-fs01.corp.ironvale.com")]
    assert make_runner(rules_dir, store, world, search).run_due() == 1
    latest = (NOW - LAG).timestamp()
    earliest = latest - 20 * 60
    assert search.calls == [(SPL, earliest, latest, 200)]
    (alert,) = store.alerts()
    drilldown = SPL + f' | search client="mfg" user="IRONVALE\\\\{p.sam}" dest="mfg-fs01.corp.ironvale.com"'
    assert alert == AlertRecord(
        alert.id, "failed_logons", "high", "mfg", "Many failed logons",
        {"user": f"IRONVALE\\{p.sam}", "dest": "mfg-fs01.corp.ironvale.com"}, NOW - 10 * MIN, NOW - 8 * MIN, 1,
        drilldown, earliest, latest, search_link(WEB, drilldown, earliest, latest), "new", "inc-1", None, NOW)
    assert store.alert(alert.id) == alert and store.alerts(status="new", client="mfg") == [alert]
    assert store.alerts(status="closed_fp") == [] and store.alerts(client="law") == []


def test_runner_dedups_repeat_results(store, world, rules_dir):
    add_rule(rules_dir, "r", SPL, lookback=20)
    search, clock = FakeSearch(), Clock(NOW)
    runner = make_runner(rules_dir, store, world, search, clock)
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    assert runner.run_due() == 1
    clock.now += 5 * MIN
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01", first=NOW - 9 * MIN, last=NOW - 2 * MIN)]
    assert runner.run_due() == 0
    (alert,) = store.alerts()
    assert (alert.count, alert.first_seen, alert.last_seen) == (2, NOW - 10 * MIN, NOW - 2 * MIN)
    earliest, latest = (NOW - LAG - 20 * MIN).timestamp(), (clock.now - LAG).timestamp()
    assert (alert.earliest, alert.latest) == (earliest, latest)  # the link covers every run that saw it
    assert alert.link == search_link(WEB, alert.spl, earliest, latest)


@pytest.mark.parametrize("case, merged", [
    ("same", True), ("triaged", True), ("closed_fp", False), ("closed", False), ("other_entity", False),
    ("other_client", False), ("swapped", False),
    ("just_within", True), ("long_after", False),
])
def test_repeats_merge_only_into_a_recent_open_alert(store, world, rules_dir, case, merged):
    add_rule(rules_dir, "r", SPL, lookback=20)  # merges within 2 x 20 minutes of the alert's last activity
    search, clock = FakeSearch(), Clock(NOW)
    runner = make_runner(rules_dir, store, world, search, clock)
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01")]  # last seen NOW - 8 min
    runner.run_due()
    (first,) = store.alerts()
    if case in ("triaged", "closed_fp", "closed"):
        store.set_alert_status(first.id, case)
    start = {"just_within": NOW + 32 * MIN, "long_after": NOW + 32 * MIN + timedelta(seconds=1)}.get(case, NOW - 6 * MIN)
    clock.now = max(start + 3 * MIN, NOW + 5 * MIN)  # the rule is due again
    dest = "MFG-DC01" if case == "other_entity" else "MFG-FS01"
    client = "law" if case == "other_client" else "mfg"
    user, dest = ("MFG-FS01", "rvasquez") if case == "swapped" else ("rvasquez", dest)
    search.rows[SPL] = [row(client=client, user=user, dest=dest, first=start, last=start + MIN)]
    assert runner.run_due() == (0 if merged else 1)
    assert len(store.alerts()) == (1 if merged else 2)
    assert store.alert(first.id).count == (2 if merged else 1)


@pytest.mark.parametrize("status", ["closed_fp", "closed"])
def test_a_closed_alert_isnt_raised_again_for_activity_it_covered(store, world, rules_dir, status):
    """Rules that look back an hour or a week see the same activity at every check: closing its alert ends it,
    until the activity carries on. Other activity at the same moments still raises its own alert."""
    add_rule(rules_dir, "r", SPL, lookback=60)
    search, clock = FakeSearch(), Clock(NOW)
    runner = make_runner(rules_dir, store, world, search, clock)
    seen = {"first": NOW - 9 * MIN, "last": NOW - 2 * MIN}
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01", **seen)]
    assert runner.run_due() == 1
    (closed,) = store.alerts()
    store.set_alert_status(closed.id, status)
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01", **seen), row(user="rvasquez", dest="MFG-DC01", **seen)]
    clock.now = NOW + 5 * MIN
    assert runner.run_due() == 1  # the other server's
    clock.now = NOW + 10 * MIN  # the same activity, still inside the lookback
    assert runner.run_due() == 0
    assert store.alert(closed.id).count == 1 and len(store.alerts()) == 2
    clock.now = NOW + 15 * MIN
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01", first=NOW - 9 * MIN, last=NOW + 13 * MIN)]
    assert runner.run_due() == 1  # it carried on: a new alert
    assert sorted((a.entities["dest"], a.status) for a in store.alerts()) == \
        sorted([("MFG-DC01", "new"), ("MFG-FS01", "new"), ("MFG-FS01", status)])


def test_activity_that_runs_into_an_incident_links_its_open_alert(store, world, rules_dir):
    """Merging ignores the answer key: a second alert for the same rule and entities would give the attack away."""
    p = world.client("mfg").people[0]
    add_rule(rules_dir, "r", SPL, lookback=20)
    search, clock = FakeSearch(), Clock(NOW)
    runner = make_runner(rules_dir, store, world, search, clock)
    search.rows[SPL] = [row(user=p.sam, dest="MFG-FS01")]  # nothing behind it yet
    runner.run_due()
    put_incident(store, world, "inc-1", NOW + 10 * MIN, NOW + 60 * MIN, users={p.id})
    put_incident(store, world, "inc-2", NOW + 10 * MIN, NOW + 60 * MIN, users={p.id})
    clock.now = NOW + 15 * MIN  # the same activity ran on into the incident
    search.rows[SPL] = [row(user=p.sam, dest="MFG-FS01", first=NOW - 10 * MIN, last=NOW + 13 * MIN)]
    assert runner.run_due() == 0
    (alert,) = store.alerts()
    assert (alert.incident_id, alert.count, alert.last_seen) == ("inc-1", 2, NOW + 13 * MIN)
    store.end_incidents(["inc-1"])
    store.execute("UPDATE incidents SET client = 'law' WHERE id = 'inc-1'")  # inc-2 would now match first
    clock.now = NOW + 20 * MIN
    search.rows[SPL] = [row(user=p.sam, dest="MFG-FS01", first=NOW - 10 * MIN, last=NOW + 18 * MIN)]
    assert runner.run_due() == 0 and len(store.alerts()) == 1
    assert store.alert(alert.id).incident_id == "inc-1"  # once linked, an alert keeps its incident


def test_broken_rule_is_recorded_and_others_run(store, world, rules_dir):
    broken = "index=wineventlog | stats count by"
    add_rule(rules_dir, "a_broken", broken)
    add_rule(rules_dir, "b_works", SPL)
    search = FakeSearch()
    search.errors[broken] = SplunkSearchError("Error in 'stats' command: The argument 'by' is invalid.")
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    assert make_runner(rules_dir, store, world, search).run_due() == 1
    runs = store.last_rule_runs()
    assert (runs["a_broken"].ok, runs["a_broken"].error, runs["a_broken"].rows) == (
        False, "Error in 'stats' command: The argument 'by' is invalid.", 0)
    assert (runs["b_works"].rule_id, runs["b_works"].at, runs["b_works"].ok, runs["b_works"].error,
            runs["b_works"].rows) == ("b_works", NOW, True, None, 1)


def test_rows_capped_at_200(store, world, rules_dir, caplog):
    add_rule(rules_dir, "many", SPL)
    search = FakeSearch()
    search.rows[SPL] = [row(user=f"user{n:03}", dest="MFG-FS01") for n in range(250)]
    with caplog.at_level(logging.WARNING, logger="siemsim.detections.runner"):
        assert make_runner(rules_dir, store, world, search).run_due() == 200
    assert search.calls[0][3] == 200 and store.last_rule_runs()["many"].rows == 200
    assert "many" in caplog.text and "200" in caplog.text


def test_max_rows_is_passed_through(store, world, rules_dir):
    add_rule(rules_dir, "few", SPL)
    search = FakeSearch()
    make_runner(rules_dir, store, world, search, max_rows=5).run_due()
    assert search.calls[0][3] == 5


@pytest.mark.parametrize("missing", ["client", "first_seen", "last_seen", "dest"])
def test_rule_missing_required_column_is_error(store, world, rules_dir, missing):
    add_rule(rules_dir, "r", SPL)
    bad = row(user="rvasquez", dest="MFG-FS01")
    del bad[missing]
    search = FakeSearch()
    search.rows[SPL] = [row(user="jdoe", dest="MFG-FS01"), bad]
    assert make_runner(rules_dir, store, world, search).run_due() == 0
    run = store.last_rule_runs()["r"]
    assert store.alerts() == [] and not run.ok and missing in run.error and run.rows == 2


@pytest.mark.parametrize("field, value, fragment", [
    ("first_seen", "yesterday", "first_seen"),
    ("last_seen", ["1765297800", "1765297860"], "last_seen"),
    ("dest", ["MFG-FS01", "MFG-DC01"], "dest"),
    ("dest", "", "dest"),
    ("client", "", "client"),
    ("client", "nowhere", "client"),
])
def test_rule_with_unusable_values_is_error(store, world, rules_dir, field, value, fragment):
    add_rule(rules_dir, "r", SPL)
    search = FakeSearch()
    search.rows[SPL] = [{**row(user="rvasquez", dest="MFG-FS01"), field: value}]
    assert make_runner(rules_dir, store, world, search).run_due() == 0
    run = store.last_rule_runs()["r"]
    assert store.alerts() == [] and not run.ok and fragment in run.error


def test_rules_run_on_their_schedule(store, world, rules_dir):
    add_rule(rules_dir, "every5", SPL, schedule=5)
    add_rule(rules_dir, "every15", OTHER_SPL, schedule=15)
    search, clock = FakeSearch(), Clock(NOW)
    runner = make_runner(rules_dir, store, world, search, clock)

    def ran_at(moment, check=runner):
        clock.now, before = moment, len(search.calls)
        check.run_due()
        return sorted(spl for spl, *_ in search.calls[before:])

    assert ran_at(NOW) == sorted([SPL, OTHER_SPL])
    assert ran_at(NOW + 5 * MIN - timedelta(seconds=1)) == []
    assert ran_at(NOW + 5 * MIN) == [SPL]
    restarted = make_runner(rules_dir, store, world, search, clock)
    assert ran_at(NOW + 6 * MIN, restarted) == []  # the schedule outlives a restart
    assert ran_at(NOW + 15 * MIN, restarted) == sorted([SPL, OTHER_SPL])
    spl, earliest, latest, _ = search.calls[-1]
    assert (earliest, latest) == ((NOW + 15 * MIN - LAG - 20 * MIN).timestamp(), (NOW + 15 * MIN - LAG).timestamp())


def test_unreachable_splunk_ends_the_pass_without_marking_rules_run(store, world, rules_dir, caplog):
    add_rule(rules_dir, "a", SPL)
    add_rule(rules_dir, "b", OTHER_SPL)
    search = FakeSearch()
    search.errors[SPL] = httpx.ConnectError("connection refused")
    runner = make_runner(rules_dir, store, world, search)
    with caplog.at_level(logging.WARNING, logger="siemsim.detections.runner"):
        assert runner.run_due() == 0
    assert store.last_rule_runs() == {} and len(search.calls) == 1 and "connection refused" in caplog.text
    del search.errors[SPL]
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    assert runner.run_due() == 1 and len(search.calls) == 3  # both rules run at the next check


def test_rule_files_are_read_again_each_check(store, world, rules_dir):
    search = FakeSearch()
    runner = make_runner(rules_dir, store, world, search)
    assert runner.run_due() == 0 and runner.rules == [] and runner.errors == []
    add_rule(rules_dir, "late", SPL)
    (rules_dir / "broken.toml").write_text('id = "broken"\n', encoding="utf-8")
    runner.run_due()
    assert [r.id for r in runner.rules] == ["late"] and search.calls
    assert len(runner.errors) == 1 and runner.errors[0].startswith("broken.toml: ")


def test_an_unexpected_failure_in_one_rule_spares_the_others(store, world, rules_dir, caplog):
    add_rule(rules_dir, "a_odd", OTHER_SPL)
    add_rule(rules_dir, "b_works", SPL)
    search = FakeSearch()
    search.errors[OTHER_SPL] = ValueError("Expecting value: line 1 column 1 (char 0)")
    search.rows[SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    with caplog.at_level(logging.ERROR, logger="siemsim.detections.runner"):
        assert make_runner(rules_dir, store, world, search).run_due() == 1
    run = store.last_rule_runs()["a_odd"]
    assert not run.ok and "Expecting value" in run.error and "a_odd" in caplog.text


def test_each_rule_raises_its_own_alerts(store, world, rules_dir):
    add_rule(rules_dir, "a", SPL)
    add_rule(rules_dir, "b", OTHER_SPL)
    search = FakeSearch()
    search.rows[SPL] = search.rows[OTHER_SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    assert make_runner(rules_dir, store, world, search).run_due() == 2
    assert sorted(a.rule_id for a in store.alerts()) == ["a", "b"]


def test_rows_are_read_leniently_where_its_safe(store, world, rules_dir):
    add_rule(rules_dir, "r", SPL)
    search = FakeSearch()
    search.rows[SPL] = [row(client=" mfg ", first=NOW - 2 * MIN, last=NOW - 9 * MIN, user="rvasquez", dest="MFG-FS01")]
    assert make_runner(rules_dir, store, world, search).run_due() == 1
    (alert,) = store.alerts()
    assert (alert.client, alert.first_seen, alert.last_seen) == ("mfg", NOW - 9 * MIN, NOW - 2 * MIN)


def test_slow_rule_times_out_without_stopping_the_others(store, world, rules_dir):
    """A single expensive rule that times out is that rule's failure, not Splunk being down: it is recorded and the
    other rules still run (Review Focus 5). A read timeout means Splunk answered but the query ran too long."""
    add_rule(rules_dir, "a_slow", SPL)
    add_rule(rules_dir, "b_works", OTHER_SPL)
    search = FakeSearch()
    search.errors[SPL] = httpx.ReadTimeout("read timed out")
    search.rows[OTHER_SPL] = [row(user="rvasquez", dest="MFG-FS01")]
    assert make_runner(rules_dir, store, world, search).run_due() == 1
    runs = store.last_rule_runs()
    assert "b_works" in runs and runs["b_works"].ok
    assert "a_slow" in runs and not runs["a_slow"].ok and "tim" in runs["a_slow"].error.lower()
