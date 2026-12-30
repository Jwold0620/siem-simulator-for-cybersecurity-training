"""Cases: group alerts, record scope, techniques, notes and pins, then close with a verdict."""
from siemsim.db import AlertRecord

from .conftest import utc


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
