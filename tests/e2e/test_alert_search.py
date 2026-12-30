"""Each alert's search, as its link opens it in Splunk, finds that alert's row and no other."""
import pytest

from siemsim.db import Store
from siemsim.detections.runner import DetectionRunner
from siemsim.grading.matching import IncidentMatcher

pytestmark = pytest.mark.splunk

RULE = r"""id = "probe"
name = "Probe"
severity = "low"
schedule_minutes = 5
lookback_minutes = 10
mitre = ["T1110"]
description = "Three made-up rows whose user names need quoting."
entity_fields = ["user", "dest"]
spl = '''| makeresults count=3 | streamstats count AS n
| eval client="mfg", dest="MFG-FS01", first_seen=_time, last_seen=_time,
    user=case(n=1, "IRONVALE\\rvasquez", n=2, "IRONVALE\\o\"brien", true(), "plain user")
| fields client, user, dest, first_seen, last_seen'''
"""


def test_each_alerts_search_finds_its_own_row(search, tmp_path, world):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "probe.toml").write_text(RULE, encoding="utf-8")
    store = Store(tmp_path / "sim.db")
    store.migrate()
    runner = DetectionRunner(rules, search, store, IncidentMatcher(store, world), "http://127.0.0.1:8000")
    assert runner.run_due() == 3, store.last_rule_runs()
    users = sorted(a.entities["user"] for a in store.alerts())
    assert users == ["IRONVALE\\o\"brien", "IRONVALE\\rvasquez", "plain user"]
    for alert in store.alerts():
        rows = search.export(alert.spl, alert.earliest, alert.latest)
        assert [r["user"] for r in rows] == [alert.entities["user"]], alert.spl
