"""IntelStore seeds the world's reputation data and looks indicators up, normalizing the query."""
from datetime import date, datetime, timedelta, timezone

import pytest

from siemsim.actions.process import hashes
from siemsim.db import Store
from siemsim.engine.family import plan_incident
from siemsim.engine.registry import load_builtin_families
from siemsim.intel.store import IntelStore
from siemsim.world.build import build_world


@pytest.fixture(scope="module")
def world():
    return build_world(1234, date(2026, 12, 1))


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "intel.db")
    s.migrate()
    yield s
    s.close()


@pytest.fixture
def intel(store, world):
    store_intel = IntelStore(store, world)
    store_intel.seed_world()
    return store_intel


def _sha256(name):
    return dict(part.split("=", 1) for part in hashes(name).split(","))["SHA256"]


def test_well_known_service_clean(intel):
    entry = intel.lookup("8.8.8.8")
    assert entry.verdict == "clean" and "Google" in entry.summary


def test_client_egress_ip(intel, world):
    client = world.client("mfg")
    assert client.name in intel.lookup(client.egress_ip).summary


def test_unknown_indicator_reads_the_shared_no_reports_line(intel):
    """An indicator with no record reads the same 'no reports' line as an incident's own unknown IOC
    (attack.NO_REPORTS), so the summary itself never reveals which indicators belong to an incident."""
    from siemsim.engine.attack import NO_REPORTS

    entry = intel.lookup("203.0.113.77")
    assert entry.verdict == "unknown" and entry.summary == NO_REPORTS


def test_incident_iocs_follow_noise_policy(world):
    families = load_builtin_families()
    start = datetime(2026, 12, 9, 16, 0, tzinfo=timezone.utc)
    latest = start + timedelta(minutes=50)
    known = total = 0
    for n in range(200):
        plan = plan_incident(families[n % len(families)], world, n, start, latest, 2, False, f"inc-{n}")
        for entry in plan.intel:
            if entry.kind == "ip":
                total += 1
                known += entry.verdict != "unknown"
    assert total and 0.5 <= known / total <= 0.7


def test_some_home_ips_have_old_reports(intel, world):
    ips = sorted({p.home_ip for p in world.all_people()})
    old = sum("low-confidence" in intel.lookup(ip).summary for ip in ips)
    assert 0.03 <= old / len(ips) <= 0.07


def test_lookup_normalizes(intel):
    sha = _sha256("powershell.exe")
    entry = intel.lookup(f"  {sha.upper()}  ")
    assert entry.verdict == "clean" and entry.kind == "hash"


def test_seed_world_is_idempotent(store, world):
    IntelStore(store, world).seed_world()
    first = store.intel_get("8.8.8.8")
    IntelStore(store, world).seed_world()
    assert store.intel_get("8.8.8.8") == first
