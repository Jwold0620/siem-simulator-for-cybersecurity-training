"""The incident runner: plays the active shift's incident stages into the generator's windows.

Stages, held events, key events and Intel entries live in the store, so a restart carries on where the last run left
off: restore() plans the active incidents again from their seeds, takes stage times from the store (a pause may have
moved them), and leaves stages that already ran alone. A stage's events stamped after the window it runs in are held
and go out with the window their time falls in, so nothing reaches Splunk before it happens.

What one due() hands out is recorded only once Splunk has taken the window (sent()): a process that stops in between
plays those stages again after the restart, rather than losing them. Key events get their searches then too, from the
events as the loop numbered them.
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from siemsim.actions.context import ProcessTable
from siemsim.actions.network import SESSION_COUNTER
from siemsim.db import HeldEvent, IncidentRecord, Store
from siemsim.engine.containment import ContainmentAction, is_ip, neutralizes
from siemsim.engine.family import IncidentPlan, KeyEvent, plan_incident, stage_context
from siemsim.engine.registry import get_family
from siemsim.engine.spl import spl_for
from siemsim.formats.event import EventGroup
from siemsim.formats.records import RecordCounter
from siemsim.timeutil import TimeWindow, utcnow
from siemsim.world.model import World

log = logging.getLogger(__name__)

Mark = tuple[str, int, int, str]  # incident id, seq, place among the stage's key events, description


class _StageRecords(RecordCounter):
    """The counter a stage plays with. Windows record numbers are private placeholders: the loop numbers Windows
    events as they go out. Firewall session numbers come from the shared counter: nothing renumbers them later, and
    they must not repeat the baseline's."""

    def __init__(self, shared: RecordCounter):
        super().__init__()
        self._shared = shared

    def next(self, host: str, channel: str) -> int:
        if channel == SESSION_COUNTER:
            return self._shared.next(host, channel)
        return super().next(host, channel)


@dataclass
class _Handout:
    """What one due() handed out, kept until sent() says Splunk took it."""
    ran: list[tuple[str, int]] = field(default_factory=list)
    held: list[HeldEvent] = field(default_factory=list)
    released: list[int] = field(default_factory=list)
    marks: list[list[Mark | None]] = field(default_factory=list)  # per group handed out, per event


class IncidentRunner:
    """The generator's IncidentSource. The generator calls due(), sent() and on_gap(); the console's shift controls
    call activate() and end_shift() from another thread, so every call takes the runner's lock."""

    def __init__(self, world: World, store: Store, tz: ZoneInfo, records: RecordCounter, procs: ProcessTable, *,
                 clock: Callable[[], datetime] = utcnow):
        self.world, self.store, self.tz, self.records, self.procs, self.clock = world, store, tz, records, procs, clock
        self._plans: dict[str, IncidentPlan] = {}
        self._containments: dict[str, list[ContainmentAction]] = {}
        self._handouts: deque[_Handout] = deque()
        self._out_stages: set[tuple[str, int]] = set()
        self._out_held: set[int] = set()
        self._lock = threading.RLock()

    def activate(self, plans: list[IncidentPlan], shift_id: int) -> None:
        with self._lock:
            for plan in plans:
                self.store.add_incident(plan, shift_id)
                self._plans[plan.incident_id] = plan

    def contain(self, incident_id: str, entity: str, kind: str, action: str, at: datetime) -> None:
        """Record a response action the console took against an incident's entity, and keep it in memory so _due
        can consult it when deciding whether to emit a stage."""
        with self._lock:
            shift_id = self.store.incident(incident_id).shift_id
            self.store.add_containment(incident_id, entity, kind, action, at, shift_id)
            self._containments.setdefault(incident_id, []).append(
                ContainmentAction(incident_id, entity, kind, action, at))

    def restore(self) -> None:
        """After a restart: plan the active incidents again from their seeds. One this version can't plan the
        same way (its family is gone or now plans differently) stops: playing on would contradict its answer key."""
        with self._lock:
            for record in self.store.active_incidents():
                plan = self._replan(record)
                if plan is None:
                    log.warning("incident %s can't carry on: this version doesn't plan it as incident family %s did "
                                "when it started; its remaining stages are skipped", record.id, record.family_id)
                    self.store.end_incidents([record.id])
                    continue
                self._plans[record.id] = plan
                self._containments[record.id] = self.store.containments_for_incident(record.id)
            if self._plans:
                log.info("carrying on with %d active incident(s)", len(self._plans))

    def _replan(self, record: IncidentRecord) -> IncidentPlan | None:
        try:
            family = get_family(record.family_id)
        except KeyError:
            return None
        plan = plan_incident(family, self.world, record.plan_seed, record.start_at, record.latest_end, record.tier,
                             record.is_twin, record.id)
        planned_at = self.store.planned_times(record.id)
        same_stages = [(s.seq, s.at, s.name, s.techniques, s.entities) for s in plan.stages] == \
            [(r.seq, planned_at[r.seq], r.name, r.techniques, r.entities) for r in record.stages]
        return plan if same_stages and plan.truth == replace(record.truth, key_events=[]) else None

    def end_shift(self, shift_id: int) -> None:
        """The shift is over: its incidents' remaining stages are skipped and their held events dropped."""
        with self._lock:
            ids = [record.id for record in self.store.incidents_for_shift(shift_id)]
            self.store.end_incidents(ids)
            for incident_id in ids:
                self._plans.pop(incident_id, None)

    def due(self, window: TimeWindow) -> list[EventGroup]:
        with self._lock:
            return self._due(window)

    def _due(self, window: TimeWindow) -> list[EventGroup]:
        handout = _Handout()
        out: list[tuple[EventGroup, list[Mark | None]]] = []
        waiting: dict[tuple[str, int], list[HeldEvent]] = {}
        for held in self.store.held_before(window.end):
            if held.id not in self._out_held:
                waiting.setdefault((held.incident_id, held.seq), []).append(held)
        for items in waiting.values():
            handout.released += [h.id for h in items]
            out.append((EventGroup(tuple(h.event for h in items), essential=True),
                        [(h.incident_id, h.seq, *h.key) if h.key else None for h in items]))
        for incident_id, seq, at in self.store.planned_stages(window.start, window.end):
            plan = self._plans.get(incident_id)
            if plan is None or (incident_id, seq) in self._out_stages:
                continue
            stage = next(s for s in plan.stages if s.seq == seq)
            if self._suppressed(plan, stage):
                self.store.mark_stage_prevented(incident_id, seq)
                continue
            sc = stage_context(self.world, self.tz, _StageRecords(self.records), self.procs, plan, stage)
            groups = stage.emit(sc, at)
            marks = {id(event): (incident_id, seq, n, entry.description) for n, (entry, event) in enumerate(sc.marked)}
            for group in groups:
                now = tuple(e for e in group.events if e.time < window.end)
                if now:
                    out.append((EventGroup(now, essential=True), [marks.get(id(e)) for e in now]))
                handout.held += [HeldEvent(incident_id, seq, e, marks[id(e)][2:] if id(e) in marks else None)
                                 for e in group.events if e.time >= window.end]
            handout.ran.append((incident_id, seq))
        handout.marks = [marks for _, marks in out]
        self._handouts.append(handout)
        self._out_stages.update(handout.ran)
        self._out_held.update(handout.released)
        return [group for group, _ in out]

    def _suppressed(self, plan: IncidentPlan, stage) -> bool:
        """True when an active containment stops this stage: a host or account in it was contained in time, or the
        incident's C2 IP was blocked in time. Re-evaluated each _due from the persisted containments, so a restart
        keeps suppression without the plan's stage list ever changing."""
        conts = self._containments.get(plan.incident_id, ())
        if not conts:
            return False
        ext_ips = {e for e in plan.truth.external if is_ip(e)}
        return any(neutralizes(c, stage, ext_ips) for c in conts)

    def sent(self, groups: list[EventGroup]) -> None:
        with self._lock:
            if len(groups) != len(self._handouts[0].marks):
                raise ValueError(f"sent() got {len(groups)} groups for a due() that handed out "
                                 f"{len(self._handouts[0].marks)}")
            handout = self._handouts.popleft()
            keys = [(m[0], m[1], m[2], KeyEvent(e.time, e.host, e.source, m[3], spl_for(e)))
                    for group, marks in zip(groups, handout.marks) for e, m in zip(group.events, marks) if m]
            self.store.record_sent(handout.ran, handout.held, handout.released, keys)
            self._out_stages.difference_update(handout.ran)
            self._out_held.difference_update(handout.released)

    def on_gap(self, gap: timedelta) -> None:
        """The process didn't run for `gap` (the PC slept, Docker paused): the shift's clock paused with it. Held
        events keep their times and go out late, as delayed logs do."""
        with self._lock:
            self.store.move_planned(self.clock() - gap, gap)
