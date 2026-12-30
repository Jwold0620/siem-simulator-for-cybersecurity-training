"""The generator: every ten seconds, the world's events since the last send go to Splunk.

The watermark (meta key `watermark`) is the end of the last window Splunk accepted. A window is generated, merged
with any incident stages that fall in it, numbered, trimmed to the budget and sent; only once Splunk has taken all of
it do the watermark, the saved record counters and the incident source's key events move. A window Splunk refuses is
kept and sent again as it was. After downtime, history is backfilled (at most 24 hours, at most half of the day's
remaining budget).

The loop owns the final record numbers: incident events take the next numbers from the shared counter as they go
out, then the whole window is renumbered in time order, so each host's channel climbs with time without gaps.
"""
from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from random import Random
from typing import Protocol

from siemsim.activity.rhythm import curve_integral
from siemsim.db import Store
from siemsim.formats.event import Event, EventGroup, raw_bytes
from siemsim.formats.records import RecordCounter, renumber, restamp
from siemsim.generator.budget import BudgetGovernor, license_day, share
from siemsim.generator.hec import EventSink, HecError
from siemsim.timeutil import GRID_SECONDS, TimeWindow, floor_time, utcnow

log = logging.getLogger(__name__)

MAX_BACKFILL = timedelta(hours=24)
GAP_PAUSE = timedelta(minutes=5)
CHUNK = timedelta(minutes=15)           # backfill, and any catching up, goes a chunk at a time
MIN_DENSITY = 0.05
DEFAULT_BYTES_PER_WEIGHT = 600_000.0    # bytes of _raw per weight-minute at density 1 (measured on a weekday)
LEARN_HORIZON = 60.0                    # weight-minutes of new evidence that replace the estimate entirely


class IncidentSource(Protocol):
    def due(self, window: TimeWindow) -> list[EventGroup]:
        """Groups of the stages that fall in the window. Record numbers in them are placeholders (render with a
        private counter): the loop numbers the events as they go out."""
        ...

    def sent(self, groups: list[EventGroup]) -> None:
        """Once Splunk has accepted the whole window: the groups due() returned for it, in due()'s order, as they
        were sent (record numbers final). Every due() is followed by one sent() unless the process stops first."""
        ...

    def on_gap(self, gap: timedelta) -> None: ...


class NullIncidents:
    def due(self, window: TimeWindow) -> list[EventGroup]:
        return []

    def sent(self, groups: list[EventGroup]) -> None:
        pass

    def on_gap(self, gap: timedelta) -> None:
        pass


class Baseline(Protocol):
    def generate(self, window: TimeWindow, density: float = 1.0) -> list[EventGroup]: ...


@dataclass
class _Pending:
    window: TimeWindow
    events: list[Event]
    incidents: list[EventGroup]  # due()'s groups, numbered, for sent()


def _chunks(start: datetime, end: datetime) -> list[TimeWindow]:
    out, moment = [], start
    while moment < end:
        out.append(TimeWindow(moment, min(moment + CHUNK, end)))
        moment += CHUNK
    return out


class GeneratorLoop:
    def __init__(self, *, store: Store, sink: EventSink, baseline: Baseline, governor: BudgetGovernor,
                 incidents: IncidentSource, records: RecordCounter, tick_seconds: int = 10,
                 clock: Callable[[], datetime] = utcnow, sink_ready_timeout_s: float = 900):
        if tick_seconds % GRID_SECONDS:
            raise ValueError(f"tick_seconds must be a multiple of {GRID_SECONDS}, so windows stay on the grid")
        self.store, self.sink, self.baseline, self.governor = store, sink, baseline, governor
        self.incidents, self.records, self.tick_seconds = incidents, records, tick_seconds
        self.clock, self.sink_ready_timeout_s = clock, sink_ready_timeout_s
        self._pending: _Pending | None = None
        self._last_tick: datetime | None = None
        self._backfilling = False
        self._report_hour: float | None = None  # the hour of the last live window, for the hourly log line
        self._hour_bytes = 0
        self._stop = threading.Event()
        saved = store.get_meta("record_counters")
        if saved:
            records.restore(json.loads(saved))  # carry on numbering where the last run left off
        estimate = store.get_meta("bytes_per_weight")
        self._bytes_per_weight = float(estimate) if estimate else DEFAULT_BYTES_PER_WEIGHT

    # --- the clock and the watermark --------------------------------------------------------------------------
    def _now(self) -> datetime:
        return floor_time(self.clock(), self.tick_seconds)

    def _watermark(self) -> datetime | None:
        saved = self.store.get_meta("watermark")
        return datetime.fromisoformat(saved) if saved else None

    # --- the public loop ---------------------------------------------------------------------------------------
    def startup(self) -> None:
        """Wait for Splunk to take data, then backfill the time the generator was down (at most 24 hours)."""
        waited = 0.0
        while not self._stop.is_set():
            try:
                if self.sink.wait_ready(self.sink_ready_timeout_s):
                    break
            except Exception:  # never crash while Splunk is starting; keep asking
                log.exception("checking whether Splunk's HTTP Event Collector is ready failed")
            waited += self.sink_ready_timeout_s
            log.warning("Splunk is still starting (no HTTP Event Collector after %.0f s); still waiting", waited)
            self._stop.wait(min(self.sink_ready_timeout_s, 5.0))
        if self._stop.is_set():
            return
        log.info("Splunk's HTTP Event Collector is ready")
        now = self._now()
        watermark = self._watermark()
        self._last_tick = now
        if watermark is not None and now - watermark > GAP_PAUSE:
            self.incidents.on_gap(now - watermark)
        sent = self._backfill(max(watermark or now - MAX_BACKFILL, now - MAX_BACKFILL), now)
        if self._pending is None and not self._stop.is_set():
            log.info("%.1f MB backfilled; streaming live", sent / 1e6)

    def tick(self) -> int:
        """Send what happened since the last send; returns the bytes of _raw Splunk accepted."""
        now = self._now()
        last, self._last_tick = self._last_tick, now
        sent = self._flush()
        if self._pending is not None:
            return sent
        watermark = self._watermark()
        if watermark is None:  # never started: begin from now
            self.store.set_meta("watermark", now.isoformat())
            return sent
        if watermark - now > GAP_PAUSE:  # the clock was set back a long way: carry on from now rather than go silent
            log.warning("the clock moved back from %s to %s; generating from now on", watermark, now)
            self.store.set_meta("watermark", now.isoformat())
            return sent
        if now <= watermark:
            return sent
        # a pause is time the loop didn't run (the PC slept, Docker paused); a refusing Splunk is not one
        since = last if last is not None else watermark
        if now - since > GAP_PAUSE:
            self.incidents.on_gap(now - since)
            return sent + self._backfill(max(watermark, now - MAX_BACKFILL), now)
        for window in _chunks(max(watermark, now - MAX_BACKFILL), now):
            done = self._run(window, self.governor.allowance(window))
            if done is None:
                break
            sent += done
        return sent

    def run_forever(self, stop: threading.Event) -> None:
        self._stop = stop
        self.startup()
        while not stop.is_set():
            try:
                self.tick()
            except Exception:
                log.exception("generator tick failed; trying again next tick")
            following = self._now() + timedelta(seconds=self.tick_seconds)
            stop.wait(max(0.05, (following - self.clock()).total_seconds()))

    # --- windows ------------------------------------------------------------------------------------------------
    def _backfill(self, start: datetime, end: datetime) -> int:
        if end <= start:
            return 0
        left = self.governor.allowance(TimeWindow(start, end), backfill=True)
        log.info("backfilling %s to %s with up to %.1f MB", start.isoformat(timespec="minutes"),
                 end.isoformat(timespec="minutes"), left / 1e6)
        sent, self._backfilling = 0, True
        try:
            for chunk in _chunks(start, end):
                if self._stop.is_set():  # docker stop waits only ten seconds; the watermark keeps the place
                    break
                done = self._run(chunk, share(left, chunk, end, self.governor.tz))
                if done is None:
                    break
                sent += done
                left -= done
        finally:
            self._backfilling = False
        return sent

    def _run(self, window: TimeWindow, allowance: int) -> int | None:
        """Generate, trim and send one window. None if Splunk didn't take all of it (it stays pending)."""
        weight = curve_integral(window.start, window.end, self.governor.tz)
        expected = self._bytes_per_weight * weight
        density = 1.0 if expected <= 0 else min(1.0, max(MIN_DENSITY, allowance / expected))
        baseline = self.baseline.generate(window, density)
        self._learn(raw_bytes(baseline) / density, weight)
        incidents = restamp(self.incidents.due(window), self.records)
        items = baseline + incidents
        order = sorted((i for i, g in enumerate(items) if g.events), key=lambda i: items[i].events[0].time)
        numbered = dict(zip(order, renumber([items[i] for i in order])))
        kept = self.governor.admit([numbered[i] for i in order], allowance, Random(f"admit:{window.start.isoformat()}"))
        mine = [numbered.get(len(baseline) + j, g) for j, g in enumerate(incidents)]
        return self._deliver(_Pending(window, [e for g in kept for e in g.events], mine))

    def _learn(self, full_bytes: float, weight: float) -> None:
        if weight <= 0:
            return
        step = min(1.0, weight / LEARN_HORIZON)
        self._bytes_per_weight += step * (full_bytes / weight - self._bytes_per_weight)

    def _flush(self) -> int:
        if self._pending is None:
            return 0
        pending, self._pending = self._pending, None
        return self._deliver(pending) or 0

    def _deliver(self, pending: _Pending) -> int | None:
        try:
            nbytes = self.sink.send(pending.events) if pending.events else 0
        except HecError as exc:
            if exc.delivered_bytes:
                self.governor.record(exc.delivered_bytes, self.clock())  # indexed, so licensed, already
            self._pending = _Pending(pending.window, pending.events[exc.delivered:], pending.incidents)
            log.warning("Splunk didn't take the events for %s to %s (%s); will send them again",
                        pending.window.start, pending.window.end, exc)
            return None
        self.governor.record(nbytes, self.clock())
        self.store.set_metas({"watermark": pending.window.end.isoformat(),  # together, so a crash can't split them
                              "record_counters": json.dumps(self.records.to_dict()),
                              "bytes_per_weight": repr(self._bytes_per_weight)})
        self.incidents.sent(pending.incidents)
        if not self._backfilling:
            self._report(pending.window.end, nbytes)
        return nbytes

    def _report(self, end: datetime, nbytes: int) -> None:
        """A line each hour, so the log shows the generator is alive and how much of the budget it uses."""
        hour = end.timestamp() // 3600
        if self._report_hour is not None and hour != self._report_hour:
            used = self.store.ledger_used(license_day(end))
            log.info("%.1f MB sent since %s; %.0f of %.0f MB used today", self._hour_bytes / 1e6,
                     datetime.fromtimestamp(self._report_hour * 3600, tz=end.tzinfo).isoformat(timespec="minutes"),
                     used / 1e6, self.governor.budget / 1e6)
            self._hour_bytes = 0
        self._report_hour = hour
        self._hour_bytes += nbytes
