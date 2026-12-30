"""Shifts: start plans and activates incidents, ending skips what's pending, and the shift debrief grades the run."""
from datetime import timedelta

import pytest

from siemsim.console.app import check_shift_clock
from siemsim.db import AlertRecord
from siemsim.engine.scheduler import INCIDENTS_PER_HOUR

from .conftest import utc


@pytest.fixture(autouse=True)
def _fast_first_incident(monkeypatch):
    monkeypatch.setenv("SIEMSIM_TEST_FIRST_INCIDENT_SECONDS", "300")


def _expected_count(tier, length_min):
    return max(1, round(INCIDENTS_PER_HOUR[tier] * length_min / 60))


def test_start_shift_plans_and_activates(client, store):
    response = client.post("/shift/start", data={"length_min": 60, "tier": 1}, follow_redirects=False)
    assert response.status_code == 303
    shift = store.active_shift()
    assert shift is not None and shift.tier == 1
    assert len(store.incidents_for_shift(shift.id)) == _expected_count(1, 60)


def test_cannot_start_second_shift(client, store):
    client.post("/shift/start", data={"length_min": 60, "tier": 1})
    response = client.post("/shift/start", data={"length_min": 90, "tier": 2})
    assert response.status_code == 409
    assert "shift is" in response.text.lower() and "running" in response.text.lower()


def test_end_shift_marks_ended_and_skips_pending(client, store):
    client.post("/shift/start", data={"length_min": 60, "tier": 1})
    shift = store.active_shift()
    client.post("/shift/end")
    assert store.shift(shift.id).status == "ended"
    incidents = store.incidents_for_shift(shift.id)
    assert incidents and all(s.status == "skipped" for inc in incidents for s in inc.stages)


def test_shift_auto_ends_after_planned_end(app, store):
    start = utc(2026, 12, 9, 16, 0)
    shift_id = store.create_shift(start, start + timedelta(minutes=60), 1, 60)
    app.state.clock = lambda: start + timedelta(minutes=61)
    check_shift_clock(app)
    assert store.shift(shift_id).status == "ended"
    assert store.active_shift() is None


def test_shift_debrief_lists_missed_incidents(client, store):
    client.post("/shift/start", data={"length_min": 60, "tier": 1})
    shift = store.active_shift()
    incident = store.incidents_for_shift(shift.id)[0]
    store.execute("UPDATE stages SET status = 'ran' WHERE incident_id = ? AND seq = 1", (incident.id,))
    response = client.get(f"/shift/{shift.id}/debrief")
    assert response.status_code == 200
    assert incident.truth.title in response.text
    assert "missed" in response.text.lower()


def test_timezone_captured_once(client, store):
    client.post("/settings/timezone", data={"tz": "Pacific/Honolulu", "explicit": "false"})
    assert store.get_meta("display_timezone") == "Pacific/Honolulu"
    client.post("/settings/timezone", data={"tz": "America/New_York", "explicit": "false"})
    assert store.get_meta("display_timezone") == "Pacific/Honolulu"


def test_explicit_timezone_change_syncs_splunk(client, store, fake_search):
    client.post("/settings/timezone", data={"tz": "Pacific/Honolulu", "explicit": "true"})
    assert ("/servicesNS/admin/user-prefs/data/user-prefs/general", {"tz": "Pacific/Honolulu"}) in fake_search.posts
