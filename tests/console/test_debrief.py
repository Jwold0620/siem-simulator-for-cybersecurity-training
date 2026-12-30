"""The case debrief: score, timeline with Splunk links, what was missed, and tier-1 hints."""
import json

from siemsim.db import AlertRecord, _truth_json, ts
from siemsim.engine.family import IncidentTruth
from siemsim.splunk.search import search_link

from .conftest import utc

HINTS = ["Check the parent process", "Check outbound 443", "Pivot to the second host"]


def _seed(store, *, tier=2, twin=False, suffix="a"):
    """A stored shift, incident (two ran stages, one key event), a linked alert and a case over it."""
    shift_id = store.create_shift(utc(2026, 12, 9, 16, 0), utc(2026, 12, 9, 22, 0), tier, 360)
    incident_id = f"inc-{suffix}"
    truth = IncidentTruth(
        family_id="phish_endpoint", title="Intrusion", expected_verdict="benign" if twin else "malicious",
        client="mfg", users={"mfg-0061"}, hosts={"MFG-WS0001", "MFG-FS01"}, external=set(),
        initial_access="T1078.004", techniques=["T1566.001", "T1003.001"],
        explanation="Encoded PowerShell from a phishing attachment.", ideal_response=["Isolate MFG-WS0001"],
        hints=list(HINTS))
    with store.transaction():
        store.execute(
            "INSERT INTO incidents (id, shift_id, family_id, is_twin, client, tier, plan_seed, start_at, "
            "latest_end, end_at, status, truth) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (incident_id, shift_id, "phish_endpoint", int(twin), "mfg", tier, 0, ts(utc(2026, 12, 9, 16, 0)),
             ts(utc(2026, 12, 9, 17, 0)), ts(utc(2026, 12, 9, 17, 0)), "ended", _truth_json(truth)))
        for seq, at, name, techs, ents in [
                (1, utc(2026, 12, 9, 16, 10), "foothold", ["T1566.001"], ["mfg-0061", "MFG-WS0001"]),
                (2, utc(2026, 12, 9, 16, 40), "spread", ["T1003.001"], ["MFG-FS01"])]:
            store.execute(
                "INSERT INTO stages (incident_id, seq, at, planned_at, name, status, techniques, entities) "
                "VALUES (?, ?, ?, ?, ?, 'ran', ?, ?)",
                (incident_id, seq, ts(at), ts(at), name, json.dumps(techs), json.dumps(sorted(ents))))
        store.execute(
            "INSERT INTO key_events (incident_id, seq, ordinal, at, host, source, description, spl) "
            "VALUES (?, 1, 0, ?, ?, ?, ?, ?)",
            (incident_id, ts(utc(2026, 12, 9, 16, 10)), "MFG-WS0001", "WinEventLog:Security",
             "WINWORD spawned powershell -enc", "search index=win EventCode=4688 proc=powershell"))
    alert_id = store.upsert_alert(AlertRecord(
        id=None, rule_id="ps_encoded_command", severity="high", client="mfg", title="Encoded PowerShell",
        entities={"host": "MFG-WS0001"}, first_seen=utc(2026, 12, 9, 16, 20), last_seen=utc(2026, 12, 9, 16, 20),
        count=1, spl="s", earliest=0.0, latest=0.0, link="http://x", status="new", incident_id=incident_id,
        case_id=None, created_at=utc(2026, 12, 9, 16, 20)))[0]
    return incident_id, alert_id, store.create_case("Intrusion", [alert_id], shift_id)


def test_debrief_shows_timeline_with_splunk_links(client, store, app):
    incident_id, _, case_id = _seed(store)
    store.close_case(case_id, "true_positive", "T1078", "lateral_movement", utc(2026, 12, 9, 17, 30))
    response = client.get(f"/cases/{case_id}/debrief")
    assert response.status_code == 200
    event = store.key_events(incident_id)[0]
    stamp = event.at.timestamp()
    link = search_link(app.state.web_url, event.spl, stamp - 300, stamp + 300)
    assert link.replace("&", "&amp;") in response.text


def test_debrief_shows_missed_hosts(client, store):
    _, _, case_id = _seed(store)
    store.add_scope(case_id, "host", "MFG-WS0001")
    store.close_case(case_id, "true_positive", "T1078", "lateral_movement", utc(2026, 12, 9, 17, 30))
    assert "MFG-FS01" in client.get(f"/cases/{case_id}/debrief").text


def test_hint_reveals_next_and_counts(client, store):
    _, _, tier1 = _seed(store, tier=1, suffix="t1")
    response = client.post(f"/cases/{tier1}/hint")
    assert store.case(tier1).hints_used == 1
    assert HINTS[0] in response.text

    _, _, tier2 = _seed(store, tier=2, suffix="t2")
    assert "Reveal a hint" not in client.get(f"/cases/{tier2}").text


def test_debrief_shows_response_subtotal(client, store):
    _, _, case_id = _seed(store)
    store.add_scope(case_id, "host", "MFG-WS0001")
    client.post(f"/cases/{case_id}/contain", data={"entity": "MFG-WS0001", "kind": "host", "action": "isolate_host"})
    store.close_case(case_id, "true_positive", "T1078", "lateral_movement", utc(2026, 12, 9, 17, 30))
    body = client.get(f"/cases/{case_id}/debrief").text
    assert "preventable" in body


def test_debrief_attributes_a_prevented_stage_to_containment(client, store):
    incident_id, _, case_id = _seed(store)
    store.add_containment(incident_id, "MFG-FS01", "host", "isolate_host", utc(2026, 12, 9, 16, 20))
    store.mark_stage_prevented(incident_id, 2)  # what the runner would have done at stage 2's time
    store.close_case(case_id, "true_positive", "T1078", "lateral_movement", utc(2026, 12, 9, 17, 30))
    body = client.get(f"/cases/{case_id}/debrief").text
    assert "prevented" in body.lower()
    assert "isolate_host" in body and "MFG-FS01" in body  # the stage is attributed to the analyst's action
