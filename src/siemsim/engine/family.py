"""What an incident is: its ground truth, its planned stages, and the protocol every incident family follows.

A family plans an incident from a seeded random generator, so the same seed always gives the same plan; a
restarted generator plans it again instead of storing it. Stages write their events only when they play.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from random import Random
from typing import Callable, Literal, Protocol
from zoneinfo import ZoneInfo

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity.rhythm import ACCOUNT_ROLES
from siemsim.engine.spl import spl_for
from siemsim.formats.event import Event, EventGroup
from siemsim.formats.records import RecordCounter
from siemsim.world.model import Client, Person, World

INTEL_KINDS = ("ip", "domain", "hash")
VERDICTS = ("malicious", "suspicious", "clean", "unknown")


@dataclass(frozen=True)
class KeyEvent:
    """An event that proves what happened, and the search that finds it in Splunk."""
    at: datetime
    host: str
    source: str
    description: str
    spl: str


@dataclass(frozen=True)
class IntelEntry:
    """What the built-in Intel page knows about an indicator. kind: ip|domain|hash;
    verdict: malicious|suspicious|clean|unknown."""
    indicator: str
    kind: str
    verdict: str
    summary: str
    tags: tuple[str, ...]
    first_seen: date | None
    country: str | None


# The Intel page's line for an indicator nobody has reputation data on. A never-seen indicator and an incident's
# own "unknown" IOC share this exact text, so the summary string never reveals which indicators belong to an incident.
UNKNOWN_SUMMARY = "No reports of this indicator."


@dataclass
class IncidentTruth:
    """The answer key for one incident. users are person ids; key events are added as the stages play."""
    family_id: str
    title: str
    expected_verdict: Literal["malicious", "benign"]
    client: str
    users: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    external: set[str] = field(default_factory=set)
    initial_access: str | None = None
    techniques: list[str] = field(default_factory=list)
    key_events: list[KeyEvent] = field(default_factory=list)
    explanation: str = ""
    ideal_response: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)


@dataclass
class StageContext:
    """What a stage plays with: the action context for writing events, and the truth it records key events in."""
    action: ActionContext
    truth: IncidentTruth
    marked: list[tuple[KeyEvent, Event]] = field(default_factory=list, init=False, repr=False)

    def key(self, event: Event, description: str) -> None:
        """Record `event` as a key event. The runner points its search at the event's final record number once the
        loop has numbered it (marked keeps the event for that)."""
        entry = KeyEvent(event.time, event.host, event.source, description, spl_for(event))
        self.truth.key_events.append(entry)
        self.marked.append((entry, event))


@dataclass(frozen=True)
class PlannedStage:
    """One stage. entities are the person ids and host names it involves. emit gets the stage's current time,
    which a pause may have moved, and returns the events the stage writes."""
    seq: int
    at: datetime
    name: str
    techniques: tuple[str, ...]
    entities: frozenset[str]
    emit: Callable[[StageContext, datetime], list[EventGroup]]


@dataclass
class IncidentPlan:
    """A planned incident. Families leave plan_seed at 0: plan_incident fills it in."""
    incident_id: str
    family_id: str
    is_twin: bool
    client: str
    tier: int
    plan_seed: int
    start: datetime
    latest_end: datetime
    stages: list[PlannedStage]
    truth: IncidentTruth
    intel: list[IntelEntry]


class Family(Protocol):
    """A kind of incident and its harmless twins. plan() must depend only on its arguments and the draws it
    makes from rng; every stage must finish by latest_end."""
    family_id: str
    tiers: frozenset[int]

    def plan(self, world: World, rng: Random, start: datetime, latest_end: datetime, tier: int, twin: bool,
             incident_id: str) -> IncidentPlan: ...


def plan_incident(family: Family, world: World, plan_seed: int, start: datetime, latest_end: datetime, tier: int,
                  twin: bool, incident_id: str) -> IncidentPlan:
    """Plan one incident from its seed, as the scheduler does, and as a restart does again."""
    plan = family.plan(world, Random(plan_seed), start, latest_end, tier, twin, incident_id)
    plan.plan_seed = plan_seed
    return plan


def stage_context(world: World, tz: ZoneInfo, records: RecordCounter, procs: ProcessTable, plan: IncidentPlan,
                  stage: PlannedStage) -> StageContext:
    """The context a stage plays in. Its randomness depends only on the incident and the stage, so a stage played
    again after a restart writes the same events."""
    rng = Random(f"stage:{plan.incident_id}:{plan.plan_seed}:{stage.seq}")
    return StageContext(ActionContext(world, tz, records, procs, rng), plan.truth)


def staff(client: Client, start: datetime, latest_end: datetime) -> list[Person]:
    """The client's people who work there throughout the incident, in any time zone (a family doesn't know the
    world's): employed from the day before start to the day after latest_end, in UTC. Shared mailboxes and
    service accounts aren't people."""
    first = (start.astimezone(timezone.utc) - timedelta(days=1)).date()
    last = (latest_end.astimezone(timezone.utc) + timedelta(days=1)).date()
    days = [first + timedelta(days=n) for n in range((last - first).days + 1)]
    return [p for p in client.people if p.role not in ACCOUNT_ROLES and all(p.employed_on(d) for d in days)]
