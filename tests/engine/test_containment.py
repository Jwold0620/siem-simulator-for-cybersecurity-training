"""The pure containment model: which action fits which kind, and whether a containment covers a stage."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from siemsim.engine.containment import ContainmentAction, covers, fits


def T(hour: int, minute: int) -> datetime:
    return datetime(2026, 1, 1, hour, minute, tzinfo=timezone.utc)


@dataclass(frozen=True)
class _Stub:
    at: datetime
    entities: frozenset[str]


def _stage(at: datetime, entities: set[str]) -> _Stub:
    return _Stub(at, frozenset(entities))


def _c(entity: str, kind: str, action: str, at: datetime) -> ContainmentAction:
    return ContainmentAction(incident_id="inc1", entity=entity, kind=kind, action=action, at=at)


def test_action_kind_mapping():
    assert fits("isolate_host", "host") and fits("block_ip", "ip")
    assert fits("lock_account", "account") and fits("revoke_sessions", "account")
    assert not fits("isolate_host", "ip")
    assert not fits("made_up_action", "host")


def test_covers_requires_entity_and_timing():
    stage = _stage(at=T(10, 0), entities={"MFG-FS01", "jdoe"})
    assert covers(_c("MFG-FS01", "host", "isolate_host", at=T(9, 0)), stage)        # before the stage -> covers
    assert covers(_c("MFG-FS01", "host", "isolate_host", at=T(10, 0)), stage)       # exactly at the stage -> covers
    assert not covers(_c("MFG-FS01", "host", "isolate_host", at=T(10, 30)), stage)  # after the stage -> no
    assert not covers(_c("OTHER", "host", "isolate_host", at=T(9, 0)), stage)       # wrong entity -> no
