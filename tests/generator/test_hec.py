import json
import re
from datetime import datetime, timezone

import httpx
import pytest

from siemsim.generator.hec import HecClient, HecError
from siemsim.formats.event import Event

# 2026-12-09 16:30:00.123456 UTC == epoch 1796833800.123456
T0 = datetime(2026, 12, 9, 16, 30, 0, 123456, tzinfo=timezone.utc)


def ev(raw: str, client: str = "mfg") -> Event:
    return Event(time=T0, index="wineventlog", sourcetype="XmlWinEventLog",
                 source="XmlWinEventLog:Security", host="MFG-DC01", client=client, raw=raw)


def split_objects(body: str) -> list[dict]:
    dec, out, i, body = json.JSONDecoder(), [], 0, body.strip()
    while i < len(body):
        obj, i = dec.raw_decode(body, i)
        out.append(obj)
        while i < len(body) and body[i].isspace():
            i += 1
    return out


class Recorder:
    """Records requests; answers with the queued statuses, then 200."""

    def __init__(self, statuses=()):
        self.requests: list[httpx.Request] = []
        self.statuses = list(statuses)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status = self.statuses.pop(0) if self.statuses else 200
        if status == 200:
            return httpx.Response(200, json={"text": "Success", "code": 0})
        return httpx.Response(status, json={"text": "Server is busy", "code": 9})


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr("siemsim.generator.hec.time.sleep", lambda s: None)


def make(rec, **kw) -> HecClient:
    return HecClient("http://splunk:8088", "tok", transport=httpx.MockTransport(rec), **kw)


def test_send_posts_batched_json_with_client_field():
    rec = Recorder()
    raws = ["alpha event", "beta event \u00fc", "gamma"]
    sent = make(rec).send([ev(r) for r in raws])
    assert len(rec.requests) == 1
    req = rec.requests[0]
    assert req.method == "POST"
    assert req.url.path == "/services/collector/event"
    assert req.headers["authorization"] == "Splunk tok"
    body = req.content.decode()
    objs = split_objects(body)
    assert len(objs) == 3
    for obj, raw in zip(objs, raws):
        assert set(obj) == {"time", "host", "source", "sourcetype", "index", "event", "fields"}
        assert obj["event"] == raw
        assert obj["fields"] == {"client": "mfg"}
        assert (obj["host"], obj["index"], obj["sourcetype"]) == ("MFG-DC01", "wineventlog", "XmlWinEventLog")
        assert obj["source"] == "XmlWinEventLog:Security"
    assert len(re.findall(r'"time":\s*1796833800\.123[,}]', body)) == 3
    assert sent == len("alpha event".encode()) + len("beta event \u00fc".encode()) + len(b"gamma")


def test_send_splits_batches_by_size():
    rec = Recorder()
    make(rec, batch_max_bytes=300).send([ev("x" * 200) for _ in range(3)])
    assert len(rec.requests) == 3
    assert all(len(split_objects(r.content.decode())) == 1 for r in rec.requests)


def test_send_splits_batches_by_count():
    rec = Recorder()
    make(rec, batch_max_events=2).send([ev("e") for _ in range(5)])
    assert [len(split_objects(r.content.decode())) for r in rec.requests] == [2, 2, 1]


def test_send_retries_then_raises():
    rec = Recorder(statuses=[503] * 10)
    with pytest.raises(HecError):
        make(rec).send([ev("a")])
    assert len(rec.requests) == 3


def test_send_recovers_after_one_busy_reply():
    rec = Recorder(statuses=[503])
    assert make(rec).send([ev("abc")]) == 3
    assert len(rec.requests) == 2


def test_send_does_not_retry_a_rejected_request():
    rec = Recorder(statuses=[400])
    with pytest.raises(HecError):
        make(rec).send([ev("a")])
    assert len(rec.requests) == 1


def test_wait_ready_polls_health():
    rec = Recorder(statuses=[503, 503, 200])
    assert make(rec).wait_ready(timeout_s=60) is True
    assert [r.url.path for r in rec.requests] == ["/services/collector/health"] * 3


def test_failure_says_how_much_reached_splunk():
    # the first batch is accepted, the second refused: the caller must not send the first again
    rec = Recorder([200, 400])
    with pytest.raises(HecError) as caught:
        make(rec, batch_max_events=2).send([ev("e" * 10) for _ in range(5)])
    assert caught.value.delivered == 2 and caught.value.delivered_bytes == 20
