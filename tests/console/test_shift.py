"""Shifts: start plans and activates incidents, ending skips what's pending, and the shift debrief grades the run."""
from datetime import timedelta

import pytest
from markupsafe import escape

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
    assert str(escape(incident.truth.title)) in response.text  # Jinja escapes e.g. the apostrophe in a twin's title
    assert "missed" in response.text.lower()


def test_timezone_captured_once(client, store):
    client.post("/settings/timezone", data={"tz": "Pacific/Honolulu", "explicit": "false"})
    assert store.get_meta("display_timezone") == "Pacific/Honolulu"
    client.post("/settings/timezone", data={"tz": "America/New_York", "explicit": "false"})
    assert store.get_meta("display_timezone") == "Pacific/Honolulu"


def test_explicit_timezone_change_syncs_splunk(client, store, fake_search):
    client.post("/settings/timezone", data={"tz": "Pacific/Honolulu", "explicit": "true"})
    assert ("/servicesNS/admin/user-prefs/data/user-prefs/general", {"tz": "Pacific/Honolulu"}) in fake_search.posts


def _blank_tz_app(store, fake_search):
    """An app whose settings leave world.timezone empty (the documented default)."""
    from fastapi.testclient import TestClient

    from siemsim.console.app import create_app
    from siemsim.settings import (
        BudgetSettings, PathSettings, Settings, ShiftSettings, SplunkSettings, StorageSettings, WorldSettings)
    settings = Settings(
        world=WorldSettings(seed=1234, timezone=""), budget=BudgetSettings(), shift=ShiftSettings(),
        splunk=SplunkSettings(web_url="http://localhost:8000"), storage=StorageSettings(),
        paths=PathSettings(db=str(store.path), detections="detections"))
    app = create_app(settings, store=store, search=fake_search, start_background=False)
    return app, TestClient(app)


TZ_PREF = "/servicesNS/admin/user-prefs/data/user-prefs/general"


def test_auto_capture_syncs_splunk_to_settings_zone_when_set(client, fake_search):
    """The reviewer's case: world.timezone is set to America/Chicago and an LA browser auto-reports its own zone.
    Settings wins, so Splunk Web is set to Chicago to match the console, not to the raw browser zone."""
    client.post("/settings/timezone", data={"tz": "America/Los_Angeles", "explicit": "false"})
    assert (TZ_PREF, {"tz": "America/Chicago"}) in fake_search.posts
    assert (TZ_PREF, {"tz": "America/Los_Angeles"}) not in fake_search.posts


def test_auto_capture_syncs_splunk_to_browser_zone_when_settings_blank(store, fake_search):
    """With world.timezone blank the world runs on UTC: the console stays UTC and Splunk Web is set to the browser's
    zone for comfortable reading (a documented, deliberate difference the user resolves by setting world.timezone)."""
    app, client = _blank_tz_app(store, fake_search)
    client.post("/settings/timezone", data={"tz": "America/Los_Angeles", "explicit": "false"})
    assert str(app.state.tz) == "UTC"
    assert (TZ_PREF, {"tz": "America/Los_Angeles"}) in fake_search.posts


def test_explicit_world_timezone_wins_over_browser_capture(client, app):
    """When world.timezone is set, a browser capture must not move the console's own clock (settings wins)."""
    assert str(app.state.tz) == "America/Chicago"
    client.post("/settings/timezone", data={"tz": "America/Denver", "explicit": "false"})
    assert str(app.state.tz) == "America/Chicago"
