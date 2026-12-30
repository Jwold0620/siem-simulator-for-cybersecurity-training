"""The containment model: the response actions, which entity-kind each one fits, and whether a containment
covers an attack stage. Pure and Splunk-free so grading and the runner can share it."""
from __future__ import annotations

import ipaddress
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
    """True when containing `c.entity` neutralizes `stage` directly: the stage involves the entity and the
    containment landed no later than the stage's time. Timing uses `<=` so a containment exactly at the stage
    still counts. Stage entities are hosts and accounts, so this never fires for block_ip (see neutralizes)."""
    return c.entity in stage.entities and c.at <= stage.at


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def neutralizes(c: ContainmentAction, stage: _Stage, ext_ips: frozenset[str] | set[str]) -> bool:
    """True when containment `c` stops `stage`: it covers the stage's host/account in time, or it blocks, in time,
    a C2 IP the incident uses (`ext_ips`). Shared by grading (credit) and the runner (suppression) so the two
    always agree on what a containment stops."""
    if covers(c, stage):
        return True
    return c.action == "block_ip" and c.entity in ext_ips and c.at <= stage.at
