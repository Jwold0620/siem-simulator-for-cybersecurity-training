"""The `siemsim` command.

    siemsim generate         stream the world's logs into Splunk, backfilling after downtime
    siemsim generate --once  run one tick of the generator, then exit
    siemsim check-splunk     say whether Splunk's HTTP Event Collector and REST API answer
    siemsim serve            run the console (and the generator and detection loops) on http://0.0.0.0:8080

Settings come from the file named by SIEMSIM_SETTINGS (default settings.toml). The HEC token and the Splunk
password come from the environment (SIEMSIM_HEC_TOKEN, SPLUNK_PASSWORD), which docker compose sets.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx

from siemsim.actions.context import ProcessTable
from siemsim.activity.engine import BaselineEngine
from siemsim.db import Store
from siemsim.formats.records import RecordCounter
from siemsim.generator.budget import BudgetGovernor
from siemsim.generator.hec import EventSink, HecClient
from siemsim.generator.loop import GeneratorLoop, NullIncidents
from siemsim.settings import Settings, SettingsError, load_settings, settings_path, world_epoch, world_seed
from siemsim.splunk.admin import apply_storage_cap, set_user_timezone
from siemsim.splunk.search import SplunkSearch, SplunkSearchError
from siemsim.timeutil import floor_time, utcnow
from siemsim.world.build import build_world

log = logging.getLogger("siemsim")

TOKEN_ENV = "SIEMSIM_HEC_TOKEN"
PASSWORD_ENV = "SPLUNK_PASSWORD"
CHECK_TIMEOUT_S = 5.0
READY_TIMEOUT_S = 60.0


class UsageError(Exception):
    """Something the user has to set before the command can run."""


def main(argv: list[str] | None = None, *, sink: EventSink | None = None, search: SplunkSearch | None = None,
         clock: Callable[[], datetime] = utcnow) -> int:
    parser = argparse.ArgumentParser(prog="siemsim", description="A SIEM training range that streams into Splunk.")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate", help="stream the world's logs into Splunk (backfills after downtime)")
    gen.add_argument("--once", action="store_true", help="run one tick of the generator, then exit")
    commands.add_parser("check-splunk", help="say whether Splunk's HTTP Event Collector and REST API answer")
    served = commands.add_parser("serve", help="run the console, generator and detection loops")
    served.add_argument("--host", default="0.0.0.0", help="address to bind (default 0.0.0.0)")
    served.add_argument("--port", type=int, default=8080, help="port to bind (default 8080)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # not a line for every batch sent to Splunk
    try:
        settings = load_settings(settings_path())
        if args.command == "check-splunk":
            return check_splunk(settings, sink or _hec(settings), search or _search(settings))
        if args.command == "serve":
            return serve(settings, host=args.host, port=args.port, sink=sink or _hec(settings),
                         search=search or _search(settings))
        return generate(settings, once=args.once, sink=sink or _hec(settings), search=search, clock=clock)
    except (SettingsError, UsageError) as exc:
        print(f"siemsim: {exc}", file=sys.stderr)
        return 2


def serve(settings: Settings, *, host: str, port: int, sink: EventSink, search: SplunkSearch) -> int:
    import uvicorn

    from siemsim.console.app import create_app
    app = create_app(settings, search=search, sink=sink)
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def check_splunk(settings: Settings, sink: EventSink, search: SplunkSearch) -> int:
    hec, api = sink.wait_ready(CHECK_TIMEOUT_S), search.wait_ready(CHECK_TIMEOUT_S)
    print(f"HTTP Event Collector ({settings.splunk.hec_url}): {'ready' if hec else 'not answering'}")
    print(f"REST API ({settings.splunk.api_url}): {'ready' if api else 'not answering'}")
    return 0 if hec and api else 1


def generate(settings: Settings, *, once: bool, sink: EventSink, search: SplunkSearch | None,
             clock: Callable[[], datetime] = utcnow, stop: threading.Event | None = None) -> int:
    store = Store(Path(settings.paths.db))
    try:
        store.migrate()
        tz = ZoneInfo(settings.world.timezone or "UTC")
        world = build_world(world_seed(store, settings), world_epoch(store, clock=clock))
        records = RecordCounter()
        loop = GeneratorLoop(store=store, sink=sink, governor=BudgetGovernor(settings.daily_budget_bytes, store, tz),
                             baseline=BaselineEngine(world, tz, records, ProcessTable(world.seed), seed=world.seed),
                             incidents=NullIncidents(), records=records, clock=clock)
        if once:
            return _once(settings, store, sink, loop, clock)
        stop = stop or _stop_on_signals()
        prepare_splunk(search or _search(settings), settings, stop)
        loop.run_forever(stop)
        return 0
    finally:
        store.close()


def _once(settings: Settings, store: Store, sink: EventSink, loop: GeneratorLoop,
          clock: Callable[[], datetime]) -> int:
    if not sink.wait_ready(READY_TIMEOUT_S):
        print(f"siemsim: Splunk's HTTP Event Collector at {settings.splunk.hec_url} isn't answering",
              file=sys.stderr)
        return 1
    if store.get_meta("watermark") is None:  # a fresh store: send the last tick's worth
        start = floor_time(clock(), loop.tick_seconds) - timedelta(seconds=loop.tick_seconds)
        store.set_meta("watermark", start.isoformat())
    print(f"sent {loop.tick():,} bytes of events")
    return 0


def prepare_splunk(search: SplunkSearch, settings: Settings, stop: threading.Event) -> None:
    """Once Splunk's REST API answers: size its indexes and show its times in the world's zone. A failure is
    logged and the generator carries on."""
    while not stop.is_set():
        if search.wait_ready(READY_TIMEOUT_S):
            total_gb, tz = settings.storage.splunk_max_gb, settings.world.timezone
            try:
                apply_storage_cap(search, total_gb)
                log.info("Splunk's indexes may store %d GB in total", total_gb)
            except (httpx.HTTPError, SplunkSearchError) as exc:
                log.warning("couldn't set Splunk's index sizes (%s); they keep their earlier sizes", exc)
            try:
                set_user_timezone(search, tz)
                log.info("Splunk shows times in %s", tz or "UTC")
            except (httpx.HTTPError, SplunkSearchError) as exc:
                log.warning("couldn't set Splunk's time zone (%s)", exc)
            return
        log.warning("Splunk's REST API isn't answering yet (it takes a few minutes to start); still waiting")


def _stop_on_signals() -> threading.Event:
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):  # docker stop sends SIGTERM: finish the tick, then exit
        signal.signal(sig, lambda *_: stop.set())
    return stop


def _hec(settings: Settings) -> HecClient:
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise UsageError(f"set {TOKEN_ENV} to Splunk's HEC token (docker compose sets it from .env or its default)")
    return HecClient(settings.splunk.hec_url, token)


def _search(settings: Settings) -> SplunkSearch:
    password = os.environ.get(PASSWORD_ENV)
    if not password:
        raise UsageError(f"set {PASSWORD_ENV} to Splunk's admin password (docker compose sets it from .env or its "
                         "default)")
    return SplunkSearch(settings.splunk.api_url, "admin", password)
