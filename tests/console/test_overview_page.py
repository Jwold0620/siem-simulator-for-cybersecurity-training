"""The Overview landing page: at-a-glance tiles and the alert queue, from analyst-visible data only."""
from types import SimpleNamespace

from siemsim.console.routes.overview import overview_stats
from siemsim.db import AlertRecord

from .conftest import utc
from .test_debrief import _seed


def _alert(store, severity, status, *, host="H1", title="An alert"):
    return store.upsert_alert(AlertRecord(
        id=None, rule_id="r", severity=severity, client="mfg", title=title, entities={"host": host},
        first_seen=utc(2026, 12, 9, 16, 0), last_seen=utc(2026, 12, 9, 16, 0), count=1, spl="s",
        earliest=0.0, latest=0.0, link="http://x", status=status, incident_id=None, case_id=None,
        created_at=utc(2026, 12, 9, 16, 0)))[0]


def test_overview_stats_counts_open_alerts_by_severity(store):
    _alert(store, "critical", "new", host="a")
    _alert(store, "critical", "triaged", host="b")   # triaged still counts as open
    _alert(store, "high", "new", host="c")
    _alert(store, "low", "closed", host="d")          # closed must be excluded
    _alert(store, "medium", "closed_fp", host="e")    # closed_fp must be excluded

    stats = overview_stats(store, rules=[])
    assert stats["open_alerts"] == 3
    assert stats["by_sev"] == {"critical": 2, "high": 1, "medium": 0, "low": 0}


def test_overview_stats_counts_open_vs_resolved_cases(store):
    _, _, open_case = _seed(store, suffix="open")
    _, _, done_case = _seed(store, suffix="done")
    store.close_case(done_case, "true_positive", "T1078", "lateral_movement", utc(2026, 12, 9, 17, 30))

    stats = overview_stats(store, rules=[])
    assert stats["open_cases"] == 1
    assert stats["resolved_cases"] == 1


def test_overview_stats_counts_errored_detections(store):
    rules = [SimpleNamespace(id="r1"), SimpleNamespace(id="r2"), SimpleNamespace(id="r3")]
    store.record_rule_run("r1", ok=True, error=None, rows=2, at=utc(2026, 12, 9, 16, 0))
    store.record_rule_run("r2", ok=False, error="search failed", rows=0, at=utc(2026, 12, 9, 16, 0))

    stats = overview_stats(store, rules=rules)
    assert stats["rules"] == 3
    assert stats["errored"] == 1


def test_overview_page_renders_tiles_and_queue(client, store):
    _alert(store, "critical", "new", host="LAW-SRV01", title="RDP from the internet")
    response = client.get("/overview")
    assert response.status_code == 200
    body = response.text
    assert "Open alerts" in body
    assert "Detections" in body
    assert "RDP from the internet" in body        # the open alert shows up in the queue


def test_overview_does_not_leak_incident_truth(client, store):
    _seed(store)  # seeds an incident whose truth explanation must never reach the console
    body = client.get("/overview").text
    assert "Encoded PowerShell from a phishing attachment" not in body
