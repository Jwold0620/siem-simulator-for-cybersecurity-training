"""The Detections page: every rule, its last run, and a rule's own page with its SPL."""
from .conftest import utc

A_RULE = "rdp_from_internet"
A_RULE_NAME = "Remote Desktop logon from an internet address"


def test_detections_page_lists_rules(client):
    body = client.get("/detections").text
    assert A_RULE_NAME in body
    assert "office_child_shell" in body or "Office app started a shell or script host" in body


def test_detections_page_shows_rule_error(client, store):
    store.record_rule_run(A_RULE, ok=False, error="search failed: Unknown command stnats", rows=0,
                          at=utc(2026, 12, 9, 16, 0))
    body = client.get("/detections").text
    assert "search failed: Unknown command stnats" in body


def test_detections_page_shows_health_summary(client, store):
    store.record_rule_run(A_RULE, ok=False, error="search failed: boom", rows=0, at=utc(2026, 12, 9, 16, 0))
    store.record_rule_run("office_child_shell", ok=True, error=None, rows=2, at=utc(2026, 12, 9, 16, 1))
    body = client.get("/detections").text
    assert "erroring <b>1</b>" in body
    assert "healthy <b>1</b>" in body


def test_rule_page_shows_spl(client):
    body = client.get(f"/detections/{A_RULE}").text
    assert "index=wineventlog EventCode=4624 LogonType=10" in body
    assert A_RULE_NAME in body


def test_rule_page_links_to_splunk(client):
    body = client.get(f"/detections/{A_RULE}").text
    assert "Open in Splunk" in body
    assert "/en-US/app/search/search?q=" in body   # a real Splunk search link
    assert "index%3Dwineventlog" in body           # built from this rule's own SPL
