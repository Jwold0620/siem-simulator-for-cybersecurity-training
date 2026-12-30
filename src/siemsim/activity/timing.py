"""Planned moments, and how a window renders them.

Baseline activity is planned ahead in absolute time, each planned thing with its own random seed, and a window
renders only what falls inside it. A window cut into 10-second ticks therefore gives the same events as one long
window, and a session keeps its real length however time is cut: its opening (the Windows records) renders in the
window that holds its start, and the firewall's line in the window that holds its end.
"""

from __future__ import annotations

import copy
import weakref
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import date, datetime, time, timedelta, timezone
from functools import partial
from operator import itemgetter
from random import Random

from siemsim.actions.context import ActionContext, group
from siemsim.actions.network import SESSION_COUNTER
from siemsim.formats.event import EventGroup
from siemsim.formats.records import RecordCounter, renumber
from siemsim.timeutil import GRID_SECONDS, TimeWindow
from siemsim.world.model import World

GROUP_SPAN = 2.1  # seconds a group of near-simultaneous events (ActionContext.times) fits in

Due = tuple[datetime, Callable[[], EventGroup]]


def on_grid(moment: datetime) -> datetime:
    """Move a moment earlier, if need be, so a group of events starting there ends before the next 10-second grid
    line: a window cut on the grid then never splits the group."""
    offset = moment.timestamp() % GRID_SECONDS
    limit = GRID_SECONDS - GROUP_SPAN
    return moment - timedelta(seconds=offset - limit) if offset > limit else moment


def with_rng(ctx: ActionContext, rng: Random, records=None) -> ActionContext:
    """The context with its own random draws (and record numbering), so whatever renders a thing renders it the
    same way in any window."""
    clone = copy.copy(ctx)
    clone.rng = rng
    if records is not None:
        clone.records = records
    return clone


def joined(*groups: EventGroup) -> EventGroup:
    return group([e for g in groups for e in g.events])


class Numbering:
    """Numbers only one part of a session: its opening (Windows records) or its close (the firewall's session
    count). The other part draws from a spare counter and is dropped, to be numbered in its own window."""

    def __init__(self, records: RecordCounter, closing: bool):
        self.records, self.closing, self.spare = records, closing, RecordCounter()

    def next(self, host: str, channel: str) -> int:
        mine = (channel == SESSION_COUNTER) == self.closing
        return (self.records if mine else self.spare).next(host, channel)


def render_part(ctx: ActionContext, seed: int | str, act: Callable[[ActionContext], EventGroup],
                part: str) -> EventGroup:
    """`part` is "all" for an instant action, or a session's "opening" (its Windows events) or "close" (the
    firewall's line): each part renders from the same seed, so both agree, and is numbered where it is emitted."""
    if part == "all":
        return act(with_rng(ctx, Random(seed)))
    closing = part == "close"
    rendered = act(with_rng(ctx, Random(seed), Numbering(ctx.records, closing)))
    return replace(rendered, events=tuple(e for e in rendered.events
                                          if (e.sourcetype != "XmlWinEventLog") == closing))


def render(items: list[Due]) -> list[EventGroup]:
    """Render what is due in time order, as non-empty groups in time order with records climbing with time."""
    items.sort(key=itemgetter(0))
    groups = [render_now() for _, render_now in items]
    return renumber(sorted((g for g in groups if g.events), key=lambda g: g.events[0].time))


class PerWorld:
    """A small cache of results that depend on one world, kept only while that world is."""

    def __init__(self, size: int):
        self.size = size
        self.slots: dict[int, tuple[weakref.ref, OrderedDict]] = {}

    def get(self, world: World, key: tuple, build: Callable[[], object]):
        slot = self.slots.get(id(world))
        if slot is None or slot[0]() is not world:
            self.slots = {k: v for k, v in self.slots.items() if v[0]() is not None}
            slot = self.slots[id(world)] = (weakref.ref(world), OrderedDict())
        cache = slot[1]
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        value = cache[key] = build()
        while len(cache) > self.size:
            cache.popitem(last=False)
        return value


@dataclass(frozen=True, slots=True, eq=False)
class Moment:
    """Something planned: `act` renders it at `at` with its own random draws. A session that opens at `begin` and
    whose end the firewall logs at `at` renders in two parts (see render_part)."""
    at: datetime
    seed: str
    act: Callable[[ActionContext], EventGroup]
    begin: datetime | None = None


class Plan:
    """Planned moments, indexed by when their parts fall."""

    def __init__(self, moments: Iterable[Moment]):
        self.by_at = sorted(moments, key=lambda m: m.at)
        self.at_keys = [m.at for m in self.by_at]
        self.by_begin = sorted((m for m in self.by_at if m.begin is not None), key=lambda m: m.begin)
        self.begin_keys = [m.begin for m in self.by_begin]

    def __len__(self) -> int:
        return len(self.by_at)

    def due(self, ctx: ActionContext, window: TimeWindow) -> list[Due]:
        """The parts of these moments that fall in the window, ready to render."""
        items: list[Due] = []
        for m in self.by_at[bisect_left(self.at_keys, window.start):bisect_left(self.at_keys, window.end)]:
            items.append((m.at, partial(render_part, ctx, m.seed, m.act, "all" if m.begin is None else "close")))
        for m in self.by_begin[bisect_left(self.begin_keys, window.start):bisect_left(self.begin_keys, window.end)]:
            items.append((m.begin, partial(render_part, ctx, m.seed, m.act, "opening")))
        return items


def deferred(fn: Callable[..., EventGroup], *args, **kwargs) -> Callable[[ActionContext], EventGroup]:
    """fn(ctx, *args, **kwargs), run once a window supplies the context."""
    return lambda ctx: fn(ctx, *args, **kwargs)


class Moments(list):
    """One planner's moments, each with its own seed under the planner's prefix."""

    def __init__(self, prefix: str):
        super().__init__()
        self.prefix = prefix

    def add(self, at: datetime, act: Callable[[ActionContext], EventGroup], begin: datetime | None = None) -> None:
        self.append(Moment(at, f"{self.prefix}:{len(self)}", act, begin))


def local_days(window: TimeWindow, tz) -> list[date]:
    """The local days whose plans can reach into the window: the day before it starts, through the day it ends."""
    first = window.start.astimezone(tz).date() - timedelta(days=1)
    last = (window.end - timedelta(microseconds=1)).astimezone(tz).date()
    return [first + timedelta(days=i) for i in range((last - first).days + 1)]


def at_local(day: date, hours: float, tz) -> datetime:
    """A grid-safe moment `hours` after the day's local midnight (past 24 reaches into the next day)."""
    return on_grid((datetime.combine(day, time(), tzinfo=tz) + timedelta(hours=hours)).astimezone(timezone.utc))


def after(moment: datetime, low: float, high: float, rng: Random) -> datetime:
    """A grid-safe moment `low` to `high` seconds after `moment`."""
    return on_grid(moment + timedelta(seconds=rng.uniform(low, high)))
