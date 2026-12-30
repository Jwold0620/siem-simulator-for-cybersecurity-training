"""Fixtures shared by every test folder, including the answer key's own tests."""
from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

import pytest

EPOCH = date(2026, 12, 1)


@pytest.fixture(scope="session")
def world():
    from siemsim.world.build import build_world

    return build_world(1234, EPOCH)


@pytest.fixture
def tz() -> ZoneInfo:
    return ZoneInfo("America/Chicago")


@pytest.fixture
def T() -> datetime:
    """Wednesday 2026-12-09, 10:30 in Chicago."""
    return datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)


@pytest.fixture
def ctx(world, tz):
    from random import Random

    from siemsim.actions.context import ActionContext, ProcessTable
    from siemsim.formats.records import RecordCounter

    return ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(42))


@pytest.fixture
def store(tmp_path):
    from siemsim.db import Store

    s = Store(tmp_path / "sim.db")
    s.migrate()
    yield s
    s.close()
