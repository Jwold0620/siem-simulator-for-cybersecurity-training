"""The Alerts queue and one alert's detail page."""
from siemsim.console.routes.alerts import alerts_summary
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


def test_alert_detail_offers_open_case(client, store):
    alert_id = _alert(store, title="Many failed logons then a success", first_seen=utc(2026, 12, 9, 16, 0))
    body = client.get(f"/alerts/{alert_id}").text
    assert "Open a case" in body
    assert 'action="/cases"' in body
    assert 'name="alert_ids"' in body and f'value="{alert_id}"' in body


def test_open_case_from_alert_links_and_triages_it(client, store):
    alert_id = _alert(store, title="Suspicious logon", first_seen=utc(2026, 12, 9, 16, 0))
    response = client.post("/cases", data={"alert_ids": [alert_id], "title": "Suspicious logon"},
                           follow_redirects=False)
    assert response.status_code in (302, 303)
    alert = store.alert(alert_id)
    assert alert.case_id is not None  # the alert now points at the new case
    assert alert.status == "triaged"  # and moved off 'new'


def test_closed_fp_alert_offers_no_case(client, store):
    alert_id = _alert(store, title="Benign scan", first_seen=utc(2026, 12, 9, 16, 0), status="closed_fp")
    body = client.get(f"/alerts/{alert_id}").text
    assert "Open a case" not in body


def test_alert_already_in_a_case_links_to_it(client, store):
    alert_id = _alert(store, title="Already escalated", first_seen=utc(2026, 12, 9, 16, 0))
    case_id = store.create_case("Already escalated", [alert_id], None)
    body = client.get(f"/alerts/{alert_id}").text
    assert f'href="/cases/{case_id}"' in body
    assert "Open a case" not in body  # already escalated — no duplicate-case button


def test_alerts_summary_counts_open_by_severity_and_closed(store):
    _alert(store, title="c", severity="critical", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    _alert(store, title="h", severity="high", status="triaged", first_seen=utc(2026, 12, 9, 16, 1))
    _alert(store, title="fp", severity="low", status="closed_fp", first_seen=utc(2026, 12, 9, 16, 2))
    s = alerts_summary(store.alerts())
    assert (s["total"], s["open"], s["critical"], s["high"], s["closed"]) == (3, 2, 1, 1, 1)


def test_alerts_view_filters_to_matching_status(client, store):
    _alert(store, title="Brand-new one", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    _alert(store, title="In-progress one", status="triaged", first_seen=utc(2026, 12, 9, 16, 1))
    body = client.get("/alerts?view=new").text
    assert "Brand-new one" in body
    assert "In-progress one" not in body  # the triaged alert is filtered out of the 'new' view


def test_alerts_list_offers_inline_open_case(client, store):
    aid = _alert(store, title="Live intrusion", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    body = client.get("/alerts").text
    assert 'action="/cases"' in body                      # the row can open a case
    assert 'name="alert_ids"' in body and f'value="{aid}"' in body


def test_alerts_list_cased_alert_links_to_its_case(client, store):
    aid = _alert(store, title="Escalated", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    cid = store.create_case("Escalated", [aid], None)
    body = client.get("/alerts").text
    assert f'href="/cases/{cid}"' in body                 # already in a case -> link to it


def test_close_fp_from_list_returns_to_the_list(client, store):
    aid = _alert(store, title="Noise", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    r = client.post(f"/alerts/{aid}/status", data={"status": "closed_fp", "return_to": "/alerts?view=new"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/alerts?view=new"    # stay in the queue, not bounce to the detail page
    assert store.alert(aid).status == "closed_fp"


def test_status_return_to_rejects_offsite_redirect(client, store):
    aid = _alert(store, title="x", status="new", first_seen=utc(2026, 12, 9, 16, 0))
    r = client.post(f"/alerts/{aid}/status", data={"status": "closed_fp", "return_to": "https://evil.test"},
                    follow_redirects=False)
    assert r.headers["location"] == f"/alerts/{aid}"      # unsafe target ignored -> detail page
