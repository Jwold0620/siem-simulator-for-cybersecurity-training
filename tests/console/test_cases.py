"""Cases: group alerts, record scope, techniques, notes and pins, then close with a verdict."""
from siemsim.db import AlertRecord

from .conftest import utc
from .test_debrief import _seed


def _alert(store, *, title="An alert", client="mfg", rule_id="rdp_from_internet"):
    record = AlertRecord(
        id=None, rule_id=rule_id, severity="high", client=client, title=title, entities={"dest": "MFG-APP01"},
        first_seen=utc(2026, 12, 9, 16, 0), last_seen=utc(2026, 12, 9, 16, 0), count=1, spl="search index=x",
        earliest=0.0, latest=0.0, link="http://localhost:8000/x", status="new", incident_id=None, case_id=None,
        created_at=utc(2026, 12, 9, 16, 0))
    return store.upsert_alert(record)[0]


def _case(store, *alert_ids):
    ids = list(alert_ids) or [_alert(store)]
    return store.create_case("A case", ids, None)


def test_create_case_from_alerts_links_them(client, store):
    a1, a2 = _alert(store, title="First"), _alert(store, title="Second")
    response = client.post("/cases", data={"title": "RDP intrusion", "alert_ids": [a1, a2]}, follow_redirects=False)
    assert response.status_code == 303
    case_id = int(response.headers["location"].rsplit("/", 1)[-1])
    case = store.case(case_id)
    assert set(case.alert_ids) == {a1, a2}
    assert store.alert(a1).status == "triaged" and store.alert(a1).case_id == case_id
    assert store.alert(a2).case_id == case_id


def test_cases_page_shows_open_and_resolved_counts(client, store):
    _case(store)  # one open case
    done = _case(store)
    store.close_case(done, "false_positive", "", "none", utc(2026, 12, 9, 17, 0))
    body = client.get("/cases").text
    assert "open <b>1</b>" in body
    assert "resolved <b>1</b>" in body


def test_add_scope_techniques_notes_pins(client, store):
    case_id = _case(store)
    client.post(f"/cases/{case_id}/scope", data={"kind": "user", "value": "IRONVALE\\jzimmerman"})
    client.post(f"/cases/{case_id}/scope", data={"kind": "host", "value": "MFG-APP01"})
    client.post(f"/cases/{case_id}/technique", data={"tid": "T1110.001"})
    client.post(f"/cases/{case_id}/notes", data={"notes": "Looks like password spraying."})
    client.post(f"/cases/{case_id}/pin", data={"url": "http://localhost:8000/s?q=1", "note": "the spray"})
    case = store.case(case_id)
    assert "IRONVALE\\jzimmerman" in case.scope_users and "MFG-APP01" in case.scope_hosts
    assert "T1110.001" in case.techniques
    assert case.notes == "Looks like password spraying."
    assert any(p["url"] == "http://localhost:8000/s?q=1" for p in case.pins)


def test_link_additional_alert(client, store):
    a1, a2 = _alert(store, title="First"), _alert(store, title="Second")
    case_id = _case(store, a1)
    client.post(f"/cases/{case_id}/link-alert", data={"alert_id": a2})
    assert set(store.case(case_id).alert_ids) == {a1, a2}
    assert store.alert(a2).status == "triaged" and store.alert(a2).case_id == case_id


def test_close_case_requires_verdict(client, store):
    case_id = _case(store)
    response = client.post(f"/cases/{case_id}/close", data={"verdict": "", "how_far": "none"})
    assert response.status_code == 400
    assert "Pick a verdict" in response.text
    assert store.case(case_id).closed_at is None


def test_close_case_redirects_to_debrief(client, store):
    case_id = _case(store)
    response = client.post(f"/cases/{case_id}/close",
                           data={"verdict": "false_positive", "initial_access": "", "how_far": "none"},
                           follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].endswith(f"/cases/{case_id}/debrief")
    closed = store.case(case_id)
    assert closed.verdict == "false_positive" and closed.closed_at is not None


def test_technique_picker_lists_attack_ids(client, store):
    case_id = _case(store)
    assert "T1110 Brute Force" in client.get(f"/cases/{case_id}").text


def test_contain_records_against_incident_and_reaches_runner(client, store, app):
    incident_id, _, case_id = _seed(store)
    store.add_scope(case_id, "host", "MFG-WS0001")
    r = client.post(f"/cases/{case_id}/contain",
                    data={"entity": "MFG-WS0001", "kind": "host", "action": "isolate_host"}, follow_redirects=False)
    assert r.status_code == 303
    (c,) = store.containments_for_incident(incident_id)
    assert (c.entity, c.kind, c.action) == ("MFG-WS0001", "host", "isolate_host")
    assert any(a.entity == "MFG-WS0001" for a in app.state.incidents._containments.get(incident_id, []))


def test_contain_rejects_action_that_does_not_fit_kind(client, store):
    _, _, case_id = _seed(store)
    r = client.post(f"/cases/{case_id}/contain",
                    data={"entity": "MFG-WS0001", "kind": "ip", "action": "isolate_host"}, follow_redirects=False)
    assert r.status_code == 400


def test_case_page_shows_contain_control_for_a_scoped_host(client, store):
    _, _, case_id = _seed(store)
    store.add_scope(case_id, "host", "MFG-WS0001")
    body = client.get(f"/cases/{case_id}").text
    assert "isolate_host" in body and "MFG-WS0001" in body


def test_case_page_notes_a_prevented_stage(client, store):
    incident_id, _, case_id = _seed(store)
    store.add_containment(incident_id, "MFG-FS01", "host", "isolate_host", utc(2026, 12, 9, 16, 20))
    store.mark_stage_prevented(incident_id, 2)
    body = client.get(f"/cases/{case_id}").text
    assert "prevented" in body.lower()
