"""The Alerts queue and one alert's detail page."""
from siemsim.db import AlertRecord

from .conftest import utc


def _alert(store, *, title, client="mfg", first_seen, severity="high", link="http://localhost:8000/x",
           status="new", rule_id="rdp_from_internet"):
    record = AlertRecord(
        id=None, rule_id=rule_id, severity=severity, client=client, title=title, entities={"dest": "MFG-APP01"},
        first_seen=first_seen, last_seen=first_seen, count=1, spl="search index=wineventlog", earliest=0.0,
        latest=0.0, link=link, status=status, incident_id=None, case_id=None, created_at=first_seen)
    alert_id, _ = store.upsert_alert(record)
    return alert_id


def test_root_redirects_to_overview(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code in (302, 307)
    assert response.headers["location"].endswith("/overview")


def test_alerts_list_newest_first(client, store):
    _alert(store, title="Older alert", first_seen=utc(2026, 12, 9, 15, 0))
    _alert(store, title="Newer alert", first_seen=utc(2026, 12, 9, 16, 0))
    body = client.get("/alerts").text
    assert "Older alert" in body and "Newer alert" in body
    assert body.index("Newer alert") < body.index("Older alert")


def test_alert_detail_has_open_in_splunk_link(client, store):
    link = "http://localhost:8000/en-US/app/search/search?q=abc&earliest=1&latest=2"
    alert_id = _alert(store, title="RDP from the internet", first_seen=utc(2026, 12, 9, 16, 0), link=link)
    body = client.get(f"/alerts/{alert_id}").text
    assert f'href="{link.replace("&", "&amp;")}"' in body  # the stored link, HTML-escaped in the attribute


def test_close_alert_as_false_positive(client, store):
    alert_id = _alert(store, title="A benign-looking alert", first_seen=utc(2026, 12, 9, 16, 0))
    response = client.post(f"/alerts/{alert_id}/status", data={"status": "closed_fp"})
    assert response.status_code in (200, 303)
    assert store.alert(alert_id).status == "closed_fp"


def test_alerts_page_shows_splunk_starting_banner(client, app):
    app.state.splunk_ready = False
    assert "Splunk is starting" in client.get("/alerts").text
