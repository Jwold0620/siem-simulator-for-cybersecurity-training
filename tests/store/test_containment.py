"""The containment store table and the prevented-stage flag."""
from __future__ import annotations

from datetime import datetime, timezone

from siemsim.db import Store, ts
from siemsim.engine.containment import ContainmentAction


def T(hour: int, minute: int) -> datetime:
    return datetime(2026, 1, 1, hour, minute, tzinfo=timezone.utc)


def _store(tmp_path) -> Store:
    store = Store(tmp_path / "db.sqlite3")
    store.migrate()
    return store


def test_add_and_read_containment_roundtrip(tmp_path):
    store = _store(tmp_path)
    store.add_containment("inc1", "MFG-FS01", "host", "isolate_host", T(10, 0), shift_id=3)
    store.add_containment("inc1", "jdoe", "account", "lock_account", T(10, 5), shift_id=3)
    store.add_containment("inc2", "1.2.3.4", "ip", "block_ip", T(9, 0), shift_id=3)

    got = store.containments_for_incident("inc1")
    assert [c.entity for c in got] == ["MFG-FS01", "jdoe"]  # ordered by time
    assert all(isinstance(c, ContainmentAction) for c in got)
    first = got[0]
    assert first.incident_id == "inc1" and first.kind == "host" and first.action == "isolate_host"
    assert first.at == T(10, 0)
    assert [c.entity for c in store.containments_for_incident("inc2")] == ["1.2.3.4"]


def test_mark_stage_prevented(tmp_path):
    store = _store(tmp_path)
    store.execute("INSERT INTO stages (incident_id, seq, at, planned_at, name, techniques, entities) "
                  "VALUES (?, ?, ?, ?, ?, ?, ?)",
                  ("inc1", 2, ts(T(10, 0)), ts(T(10, 0)), "stage2", "[]", "[]"))
    store.mark_stage_prevented("inc1", 2)
    (status,), = store.query("SELECT status FROM stages WHERE incident_id = ? AND seq = ?", ("inc1", 2))
    assert status == "prevented"
