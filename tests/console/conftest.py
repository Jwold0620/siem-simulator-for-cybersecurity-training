"""Fixtures for the console: an app wired to a temp store and a fake Splunk, with the background threads off."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from siemsim.console.app import create_app
from siemsim.db import Store
from siemsim.settings import (
    BudgetSettings, PathSettings, Settings, ShiftSettings, SplunkSettings, StorageSettings, WorldSettings)

REPO = Path(__file__).resolve().parents[2]


class FakeSearch:
    """A stand-in for SplunkSearch: never ready in tests, so the background threads would idle (they are off)."""

    def __init__(self):
        self.rows, self.errors, self.calls, self.posts = {}, {}, [], []

    def wait_ready(self, timeout_s: float) -> bool:
        return False

    def export(self, spl, earliest, latest, max_rows=200):
        self.calls.append((spl, earliest, latest, max_rows))
        if spl in self.errors:
            raise self.errors[spl]
        return [dict(r) for r in self.rows.get(spl, [])][:max_rows]

    def post(self, path, form):
        self.posts.append((path, dict(form)))
        return {"entry": []}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "console.db")
    s.migrate()
    yield s
    s.close()


@pytest.fixture
def fake_search():
    return FakeSearch()


@pytest.fixture
def settings(store):
    return Settings(
        world=WorldSettings(seed=1234, timezone="America/Chicago"),
        budget=BudgetSettings(), shift=ShiftSettings(), splunk=SplunkSettings(web_url="http://localhost:8000"),
        storage=StorageSettings(), paths=PathSettings(db=str(store.path), detections=str(REPO / "detections")))


@pytest.fixture
def app(settings, store, fake_search):
    return create_app(settings, store=store, search=fake_search, start_background=False)


@pytest.fixture
def client(app):
    return TestClient(app)


def utc(year, month, day, hour, minute):
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)
