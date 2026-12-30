"""The baseline: everything the world does in a window, from every client's people, IT and the lookalikes."""
from __future__ import annotations

from random import Random
from zoneinfo import ZoneInfo

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.activity.it_ops import it_activity
from siemsim.activity.lookalikes import lookalike_activity
from siemsim.activity.people import people_activity
from siemsim.formats.event import EventGroup
from siemsim.formats.records import RecordCounter, renumber
from siemsim.timeutil import TimeWindow
from siemsim.world.model import World


class BaselineEngine:
    def __init__(self, world: World, tz: ZoneInfo, records: RecordCounter, procs: ProcessTable, seed: int):
        self.world, self.tz, self.records, self.procs, self.seed = world, tz, records, procs, seed

    def generate(self, window: TimeWindow, density: float = 1.0) -> list[EventGroup]:
        """The window's baseline as event groups in time order. `density` (0-1) thins people's random activity at
        their desks and their PCs' background traffic; planned steps, IT's work and the lookalikes stay whole, so
        no story loses a part. The same window and starting record counts give the same events."""
        rng = Random(f"{self.seed}:{window.start.isoformat()}")
        ctx = ActionContext(self.world, self.tz, self.records, self.procs, rng)
        groups: list[EventGroup] = []
        for client in self.world.clients:
            groups += people_activity(ctx, client, window, density=density)
        groups += it_activity(ctx, window)
        groups += lookalike_activity(ctx, window)
        # each source numbered its own records; one host's log mixes them, so deal the numbers out again in time order
        return renumber(sorted(groups, key=lambda g: g.events[0].time))
