"""The containment model: the response actions, which entity-kind each one fits, and whether a containment
covers an attack stage. Pure and Splunk-free so grading and the runner can share it."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

ACTIONS = ("isolate_host", "lock_account", "revoke_sessions", "block_ip")
KINDS = ("host", "account", "ip")

# Each action targets exactly one kind of entity. lock_account and revoke_sessions both act on an account:
# for v1 grading and suppression they are equivalent "account contained" (design: cloud-account tagging skipped).
ACTION_KIND = {
    "isolate_host": "host",
    "lock_account": "account",
    "revoke_sessions": "account",
    "block_ip": "ip",
}


def fits(action: str, kind: str) -> bool:
    """True when `action` is a real action and targets this `kind` of entity."""
    return ACTION_KIND.get(action) == kind


@dataclass(frozen=True)
class ContainmentAction:
    """One action the analyst took: contain `entity` (of `kind`) on `incident_id` with `action`, at time `at`."""
    incident_id: str
    entity: str
    kind: str
    action: str
    at: datetime


class _Stage(Protocol):
    """What covers() needs of a stage — satisfied by both StageRecord and PlannedStage."""
    at: datetime
    entities: frozenset[str]


def covers(c: ContainmentAction, stage: _Stage) -> bool:
    """True when containing `c.entity` neutralizes `stage`: the stage involves the entity and the containment
    landed no later than the stage's time. Timing uses `<=` so a containment exactly at the stage still counts."""
    return c.entity in stage.entities and c.at <= stage.at
