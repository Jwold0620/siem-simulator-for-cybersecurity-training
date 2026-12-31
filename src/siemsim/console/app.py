"""The console's FastAPI application and its background threads.

`create_app` wires the routes to a Store, a world and (when it serves for real) Splunk. With `start_background`
False — as the tests build it — no threads run and nothing reaches out to Splunk; the pages read the store alone.
When it serves for real, three daemon threads run: the generator loop, the detection runner (every 60 s), and a
15-second checker that waits for Splunk, then sizes its indexes, seeds Intel and marks the console ready.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from siemsim.actions.context import ProcessTable
from siemsim.activity.engine import BaselineEngine
from siemsim.console.routes import alerts, cases, detections, intel, overview, shift
from siemsim.db import Store
from siemsim.formats.records import RecordCounter
from siemsim.generator.budget import BudgetGovernor
from siemsim.generator.hec import EventSink
from siemsim.generator.loop import GeneratorLoop
from siemsim.grading.matching import IncidentMatcher
from siemsim.settings import Settings, world_epoch, world_seed
from siemsim.splunk.admin import apply_storage_cap
from siemsim.splunk.search import SplunkSearch, SplunkSearchError
from siemsim.timeutil import utcnow
from siemsim.world.build import build_world

log = logging.getLogger("siemsim.console")

HERE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(HERE / "templates"))
READY_TIMEOUT_S = 15.0
DETECTION_EVERY_S = 60.0
CHECK_EVERY_S = 15.0


def create_app(settings: Settings, *, store: Store | None = None, search: SplunkSearch | None = None,
               sink: EventSink | None = None, start_background: bool = True) -> FastAPI:
    app = FastAPI(title="SIEM Simulator Console")
    owns_store = store is None
    if store is None:
        store = Store(Path(settings.paths.db))
        store.migrate()
    app.state.settings = settings
    app.state.store = store
    app.state.world = build_world(world_seed(store, settings), world_epoch(store))
    app.state.tz = ZoneInfo(settings.world.timezone or "UTC")
    app.state.search = search
    app.state.sink = sink
    app.state.splunk_ready = False
    app.state.detections_dir = Path(settings.paths.detections)
    app.state.web_url = settings.splunk.web_url
    app.state.templates = templates
    app.state.clock = utcnow
    # the incident source is built here, not only on the serving path, so the Shift routes can drive it in tests too
    records = RecordCounter()
    procs = ProcessTable(app.state.world.seed)
    app.state.records = records
    app.state.procs = procs
    app.state.incidents = _incident_runner(app.state.world, store, app.state.tz, records, procs)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    app.include_router(overview.router)
    app.include_router(alerts.router)
    app.include_router(cases.router)
    app.include_router(detections.router)
    app.include_router(intel.router)
    app.include_router(shift.router)
    _seed_intel(store, app.state.world)

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/overview")

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"status": "ok", "splunk_ready": app.state.splunk_ready}

    if start_background:
        _start_background(app, settings, store, search, sink)
    elif owns_store:
        app.add_event_handler("shutdown", store.close)
    return app


def check_shift_clock(app: FastAPI) -> None:
    """End the active shift once its planned end has passed. Driven by the background checker and the tests."""
    shift_record = app.state.store.active_shift()
    if shift_record is not None and app.state.clock() >= shift_record.planned_end:
        end_shift(app, shift_record.id)


def end_shift(app: FastAPI, shift_id: int) -> None:
    """Skip the shift's pending stages and mark it ended, at the app's clock."""
    now = app.state.clock()
    runner = app.state.incidents
    if runner is not None:
        runner.end_shift(shift_id)
    else:
        app.state.store.end_incidents([inc.id for inc in app.state.store.incidents_for_shift(shift_id)])
    app.state.store.end_shift_record(shift_id, now)


def _start_background(app: FastAPI, settings: Settings, store: Store, search: SplunkSearch | None,
                      sink: EventSink | None) -> None:
    """The real serving path: build the engine and run its loops in daemon threads."""
    world, tz = app.state.world, app.state.tz
    records, procs, runner = app.state.records, app.state.procs, app.state.incidents
    if runner is not None:
        runner.restore()
    stop = threading.Event()
    app.state.stop = stop
    _daemon(lambda s: _watch_shift(app, s), stop)
    if sink is not None:
        loop = GeneratorLoop(
            store=store, sink=sink, baseline=BaselineEngine(world, tz, records, procs, seed=world.seed),
            governor=BudgetGovernor(settings.daily_budget_bytes, store, tz),
            incidents=runner or _NoIncidents(), records=records)
        _daemon(loop.run_forever, stop)
    if search is not None:
        detector = DetectionRunnerThread(settings, search, store, world)
        _daemon(detector.run, stop)
        _daemon(lambda s: _watch_splunk(app, search, settings, s), stop)

    @app.on_event("shutdown")
    def _shutdown() -> None:
        stop.set()
        store.close()


def _incident_runner(world, store, tz, records, procs):
    """The incident source, if the engine's runner is available; a plain generator otherwise."""
    try:
        from siemsim.engine.runner import IncidentRunner
    except ImportError:  # the engine's runner is optional for a bare console
        return None
    return IncidentRunner(world, store, tz, records, procs)


class _NoIncidents:
    def due(self, window):
        return []

    def sent(self, groups):
        return None

    def on_gap(self, gap):
        return None


class DetectionRunnerThread:
    """Runs the detection rules every 60 seconds, once Splunk answers."""

    def __init__(self, settings: Settings, search: SplunkSearch, store: Store, world) -> None:
        from siemsim.detections.runner import DetectionRunner
        self.runner = DetectionRunner(Path(settings.paths.detections), search, store,
                                      IncidentMatcher(store, world), settings.splunk.web_url)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.runner.run_due()
            except Exception:  # a loop that catches everything the runner raises, so one bad run can't kill it
                log.exception("the detection run raised; carrying on")
            stop.wait(DETECTION_EVERY_S)


def _watch_shift(app: FastAPI, stop: threading.Event) -> None:
    """End the active shift when its planned end passes. Runs whether or not Splunk is wired."""
    while not stop.is_set():
        try:
            check_shift_clock(app)
        except Exception:  # a shift bookkeeping error must not kill the checker
            log.exception("the shift checker raised; carrying on")
        stop.wait(CHECK_EVERY_S)


def _watch_splunk(app: FastAPI, search: SplunkSearch, settings: Settings, stop: threading.Event) -> None:
    """Wait for Splunk; once it answers, size its indexes, seed Intel, and mark the console ready."""
    while not stop.is_set():
        if not app.state.splunk_ready and search.wait_ready(READY_TIMEOUT_S):
            try:
                apply_storage_cap(search, settings.storage.splunk_max_gb)
            except (httpx.HTTPError, SplunkSearchError) as exc:
                log.warning("couldn't set Splunk's index sizes (%s)", exc)
            app.state.splunk_ready = True
        stop.wait(CHECK_EVERY_S)


def _seed_intel(store: Store, world) -> None:
    """Seed the Intel page's reputation data. Called once at startup; a re-seed is idempotent."""
    try:
        from siemsim.intel.store import IntelStore
    except ModuleNotFoundError:
        return
    try:
        IntelStore(store, world).seed_world()
    except Exception:  # Intel is a convenience; its failure must not stop the console serving
        log.exception("couldn't seed Intel data")


def _daemon(target, stop: threading.Event) -> threading.Thread:
    thread = threading.Thread(target=target, args=(stop,), daemon=True)
    thread.start()
    return thread
