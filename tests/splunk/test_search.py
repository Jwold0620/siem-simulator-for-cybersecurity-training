import json
from urllib.parse import parse_qs

import httpx
import pytest

from siemsim.splunk.search import SplunkSearch, SplunkSearchError, search_link


class Export:
    """Fake export endpoint: records the form it received and streams the given JSON lines."""

    def __init__(self, lines=(), status=200, body=None):
        self.forms: list[dict] = []
        self.lines, self.status, self.body = list(lines), status, body

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/services/search/v2/jobs/export"
        self.forms.append({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
        if self.body is not None:
            return httpx.Response(self.status, json=self.body)
        return httpx.Response(self.status, text="\n".join(json.dumps(x) for x in self.lines))


def make(handler) -> SplunkSearch:
    return SplunkSearch("http://splunk:8089", "admin", "pw", transport=httpx.MockTransport(handler))


def row(i, **fields):
    return {"preview": False, "offset": i, "result": fields}


def test_export_parses_json_lines_results():
    h = Export([row(0, user="jdoe", count="3"), row(1, user="asmith", count="1")])
    assert make(h).export("index=x", -3600, "now") == [{"user": "jdoe", "count": "3"},
                                                       {"user": "asmith", "count": "1"}]
    form = h.forms[0]
    assert form["output_mode"] == "json"
    assert (form["earliest_time"], form["latest_time"]) == ("-3600", "now")


def test_export_skips_preview_rows():
    h = Export([{"preview": True, "offset": 0, "result": {"a": "partial"}}, row(0, a="final")])
    assert make(h).export("index=x", "-1h", "now") == [{"a": "final"}]


def test_export_prefixes_search_keyword():
    h = Export([])
    s = make(h)
    s.export("index=x", "-1h", "now")
    s.export("| tstats count where index=x", "-1h", "now")
    s.export("  search index=y", "-1h", "now")
    assert [f["search"] for f in h.forms] == ["search index=x", "| tstats count where index=x", "search index=y"]


def test_export_raises_with_splunk_message_on_error():
    h = Export(status=400, body={"messages": [{"type": "FATAL", "text": "Unknown search command 'foo'."}]})
    with pytest.raises(SplunkSearchError, match="Unknown search command 'foo'."):
        make(h).export("index=x | foo", "-1h", "now")


def test_export_raises_on_fatal_message_inside_stream():
    h = Export([row(0, a="1"), {"preview": False, "messages": [{"type": "FATAL", "text": "Error in 'eval' command"}]}])
    with pytest.raises(SplunkSearchError, match="Error in 'eval' command"):
        make(h).export("index=x", "-1h", "now")


def test_export_caps_rows():
    h = Export([row(i, n=str(i)) for i in range(500)])
    rows = make(h).export("index=x", "-1h", "now")
    assert len(rows) == 200
    assert rows[-1] == {"n": "199"}


def test_search_link_encodes_query():
    assert search_link("http://localhost:8000", "index=x | stats count", 1.0, 2.0) == (
        "http://localhost:8000/en-US/app/search/search"
        "?q=search%20index%3Dx%20%7C%20stats%20count&earliest=1.000&latest=2.000")
