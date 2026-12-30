from datetime import UTC, datetime, timedelta

from siemsim import cli
from siemsim.db import Store

NOW = datetime(2026, 12, 9, 16, 30, tzinfo=UTC)


class FakeSink:
    def __init__(self, ready=True):
        self.ready, self.sent = ready, []

    def wait_ready(self, timeout_s):
        return self.ready

    def send(self, events):
        self.sent.extend(events)
        return sum(len(e.raw.encode()) for e in events)


class FakeSearch:
    def __init__(self, ready):
        self.ready = ready

    def wait_ready(self, timeout_s):
        return self.ready


def settings_file(tmp_path, monkeypatch, extra=""):
    path = tmp_path / "settings.toml"
    path.write_text(f'[paths]\ndb = "{(tmp_path / "sim.db").as_posix()}"\n{extra}')
    monkeypatch.setenv("SIEMSIM_SETTINGS", str(path))
    return path


def test_generate_once_with_fake_sink(tmp_path, monkeypatch):
    settings_file(tmp_path, monkeypatch, "[world]\nseed = 1234\n")
    sink = FakeSink()
    assert cli.main(["generate", "--once"], sink=sink, clock=lambda: NOW) == 0
    assert sink.sent and all(NOW - timedelta(seconds=10) <= e.time < NOW for e in sink.sent)
    store = Store(tmp_path / "sim.db")
    assert store.get_meta("watermark") == NOW.isoformat()
    assert store.get_meta("world_seed") is None and store.get_meta("world_epoch") == "2026-12-09"
    store.close()


def test_generate_once_reports_splunk_not_answering(tmp_path, monkeypatch, capsys):
    settings_file(tmp_path, monkeypatch)
    assert cli.main(["generate", "--once"], sink=FakeSink(ready=False), clock=lambda: NOW) == 1
    assert "HTTP Event Collector" in capsys.readouterr().err


def test_generate_needs_the_hec_token(tmp_path, monkeypatch, capsys):
    settings_file(tmp_path, monkeypatch)
    monkeypatch.delenv("SIEMSIM_HEC_TOKEN", raising=False)
    assert cli.main(["generate", "--once"], clock=lambda: NOW) == 2
    assert "SIEMSIM_HEC_TOKEN" in capsys.readouterr().err


def test_bad_settings_are_reported_not_raised(tmp_path, monkeypatch, capsys):
    settings_file(tmp_path, monkeypatch, "[budget]\ndaily_mb = 900\n")
    assert cli.main(["generate", "--once"], sink=FakeSink(), clock=lambda: NOW) == 2
    assert "daily_mb" in capsys.readouterr().err


def test_check_splunk_reports_each_service(tmp_path, monkeypatch, capsys):
    settings_file(tmp_path, monkeypatch)
    assert cli.main(["check-splunk"], sink=FakeSink(), search=FakeSearch(False)) == 1
    out = capsys.readouterr().out
    assert "HTTP Event Collector" in out and "ready" in out and "not answering" in out
    assert cli.main(["check-splunk"], sink=FakeSink(), search=FakeSearch(True)) == 0


def test_generate_keeps_the_log_readable(tmp_path, monkeypatch):
    import logging
    settings_file(tmp_path, monkeypatch)
    monkeypatch.setattr(logging.getLogger("httpx"), "level", logging.NOTSET)
    cli.main(["generate", "--once"], sink=FakeSink(), clock=lambda: NOW)
    assert logging.getLogger("httpx").level == logging.WARNING  # no line per HEC request


def test_generate_prepares_splunk_once_it_answers(tmp_path, monkeypatch):
    import threading
    from urllib.parse import parse_qs

    import httpx

    from siemsim.settings import load_settings
    from siemsim.splunk.search import SplunkSearch
    calls = []

    def handler(request):
        if request.method == "POST":
            calls.append((request.url.path, parse_qs(request.content.decode(), keep_blank_values=True)))
        return httpx.Response(200, json={"entry": []})
    path = settings_file(tmp_path, monkeypatch, '[world]\ntimezone = "America/Chicago"\n[storage]\nsplunk_max_gb = 10\n')
    search = SplunkSearch("http://splunk:8089", "admin", "pw", transport=httpx.MockTransport(handler))
    cli.prepare_splunk(search, load_settings(path), threading.Event())
    sizes = {p.rsplit("/", 1)[1]: int(f["maxTotalDataSizeMB"][0]) for p, f in calls if "indexes" in p}
    assert sum(sizes.values()) == 10 * 1024
    assert ("/servicesNS/admin/user-prefs/data/user-prefs/general", {"tz": ["America/Chicago"]}) in calls
