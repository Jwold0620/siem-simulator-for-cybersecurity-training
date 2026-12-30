"""The simulator's own state, in one SQLite file: settings it learns, the data budget's ledger, and (from later
features) incidents, alerts and cases. One connection is shared by the generator, the detection runner and the
console, so every statement runs under one lock."""
from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from siemsim.engine.containment import ContainmentAction
from siemsim.engine.family import IncidentPlan, IncidentTruth, IntelEntry, KeyEvent
from siemsim.formats.event import Event
from siemsim.timeutil import utcnow

# Each feature appends the tables it keeps; migrate() creates whatever is missing and never drops anything.
SCHEMA: list[str] = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS ledger (day TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0)",
    # shifts and their incidents: the answer key, which never goes to Splunk. Times are ts() text.
    "CREATE TABLE IF NOT EXISTS shifts (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, "
    "planned_end TEXT NOT NULL, ended_at TEXT, tier INTEGER NOT NULL, length_min INTEGER NOT NULL, "
    "paused_seconds REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active')",
    "CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, shift_id INTEGER NOT NULL, family_id TEXT NOT NULL, "
    "is_twin INTEGER NOT NULL, client TEXT NOT NULL, tier INTEGER NOT NULL, plan_seed INTEGER NOT NULL, "
    "start_at TEXT NOT NULL, latest_end TEXT NOT NULL, end_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', "
    "truth TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS stages (incident_id TEXT NOT NULL, seq INTEGER NOT NULL, at TEXT NOT NULL, "
    "planned_at TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'planned', techniques TEXT NOT NULL, "
    "entities TEXT NOT NULL, PRIMARY KEY (incident_id, seq))",
    "CREATE TABLE IF NOT EXISTS pending_events (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, "
    "seq INTEGER NOT NULL, at TEXT NOT NULL, event TEXT NOT NULL, key_ordinal INTEGER, key_description TEXT)",
    "CREATE INDEX IF NOT EXISTS pending_events_at ON pending_events (at)",
    "CREATE TABLE IF NOT EXISTS key_events (incident_id TEXT NOT NULL, seq INTEGER NOT NULL, ordinal INTEGER NOT NULL, "
    "at TEXT NOT NULL, host TEXT NOT NULL, source TEXT NOT NULL, description TEXT NOT NULL, spl TEXT NOT NULL, "
    "PRIMARY KEY (incident_id, seq, ordinal))",
    "CREATE TABLE IF NOT EXISTS intel (indicator TEXT PRIMARY KEY, kind TEXT NOT NULL, verdict TEXT NOT NULL, "
    "summary TEXT NOT NULL, tags TEXT NOT NULL, first_seen TEXT, country TEXT)",
    # detections (Task 14)
    "CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, "
    "severity TEXT NOT NULL, client TEXT NOT NULL, title TEXT NOT NULL, entities TEXT NOT NULL, dedup_key TEXT NOT NULL, "
    "first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL, spl TEXT NOT NULL, earliest REAL NOT NULL, "
    "latest REAL NOT NULL, link TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', incident_id TEXT, case_id INTEGER, "
    "created_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS alerts_dedup ON alerts (dedup_key, last_seen)",
    "CREATE TABLE IF NOT EXISTS rule_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, at TEXT NOT NULL, "
    "ok INTEGER NOT NULL, error TEXT, rows INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS rule_runs_rule ON rule_runs (rule_id, id)",
    # cases (Task 20): the trainee's work on a group of alerts
    "CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, shift_id INTEGER, "
    "created_at TEXT NOT NULL, closed_at TEXT, verdict TEXT, initial_access TEXT, how_far TEXT, "
    "notes TEXT NOT NULL DEFAULT '', hints_used INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS case_scope (case_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS case_techniques (case_id INTEGER NOT NULL, tid TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS case_pins (case_id INTEGER NOT NULL, url TEXT NOT NULL, note TEXT NOT NULL DEFAULT '')",
    "CREATE TABLE IF NOT EXISTS grades (case_id INTEGER PRIMARY KEY, grade TEXT NOT NULL)",
    # containment (Phase 2): the analyst's response actions; a stage's status 'prevented' marks one suppressed by
    # a containment that covered it in time
    "CREATE TABLE IF NOT EXISTS containment (id INTEGER PRIMARY KEY AUTOINCREMENT, shift_id INTEGER, "
    "incident_id TEXT NOT NULL, entity TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS containment_incident ON containment (incident_id, at)",
]
ALERT_STATUSES = ("new", "triaged", "closed_fp", "closed")  # closed_fp: closed as a false positive
CLOSED = ("closed_fp", "closed")
CASE_VERDICTS = ("true_positive", "benign_true_positive", "false_positive")
HOW_FAR = ("none", "initial_access", "execution", "persistence", "lateral_movement", "objectives")
CASE_UPDATABLE = ("title", "notes", "hints_used", "verdict", "initial_access", "how_far", "closed_at", "shift_id")
RULE_RUNS_KEPT = 100  # per rule: enough for the Detections page's history, without growing for ever
_TS = "%Y-%m-%dT%H:%M:%S.%fZ"


def ts(moment: datetime) -> str:
    """A time as fixed-width UTC text, so SQL orders and compares times as it does strings."""
    if moment.tzinfo is None:
        raise ValueError("the store keeps only timezone-aware times")
    return moment.astimezone(timezone.utc).strftime(_TS)


def from_ts(text: str) -> datetime:
    return datetime.strptime(text, _TS).replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class ShiftRecord:
    id: int
    started_at: datetime
    planned_end: datetime  # a pause moves it later
    ended_at: datetime | None
    tier: int
    length_min: int
    paused_seconds: float
    status: str  # active|ended


@dataclass(frozen=True)
class StageRecord:
    seq: int
    at: datetime  # a pause moves a planned stage later
    name: str
    status: str  # planned|ran|skipped|prevented
    techniques: tuple[str, ...]
    entities: frozenset[str]


@dataclass(frozen=True)
class IncidentRecord:
    id: str
    shift_id: int
    family_id: str
    is_twin: bool
    client: str
    tier: int
    plan_seed: int
    start_at: datetime
    latest_end: datetime  # as planned: a restart plans again from it
    end_at: datetime  # latest_end, moved later by pauses
    status: str  # active|ended
    truth: IncidentTruth  # key events: those recorded so far
    stages: list[StageRecord]


@dataclass(frozen=True)
class HeldEvent:
    """An incident event stamped after the window its stage ran in, waiting for its time to come."""
    incident_id: str
    seq: int
    event: Event
    key: tuple[int, str] | None = None  # (place among the stage's key events, description) for a key event
    id: int | None = None  # set once stored


@dataclass(frozen=True)
class AlertRecord:
    """An alert in the queue. entities are the rule's entity_fields as its search wrote them. spl is the rule's
    search narrowed to this alert's client and entities; earliest and latest (epoch seconds) span every run that saw
    it, and link opens that search over that span in Splunk."""
    id: int | None  # None until stored
    rule_id: str
    severity: str
    client: str
    title: str
    entities: dict[str, str]
    first_seen: datetime
    last_seen: datetime
    count: int  # how many rule runs saw it
    spl: str
    earliest: float
    latest: float
    link: str
    status: str  # one of ALERT_STATUSES
    incident_id: str | None
    case_id: int | None
    created_at: datetime | None = None  # when the console raised it: the time the trainee could first see it


@dataclass(frozen=True)
class RuleRun:
    rule_id: str
    at: datetime
    ok: bool
    error: str | None  # Splunk's message, or what was wrong with the results
    rows: int


@dataclass(frozen=True)
class CaseRecord:
    """A trainee's case: the alerts they grouped, the scope, techniques, notes and pins they recorded, and — once
    closed — the verdict and how far they judged the intrusion got. alert_ids are the alerts pointing at it."""
    id: int | None
    title: str
    shift_id: int | None
    created_at: datetime
    closed_at: datetime | None
    verdict: str | None
    initial_access: str | None
    how_far: str | None
    notes: str
    hints_used: int
    alert_ids: list[int]
    scope_users: list[str]
    scope_hosts: list[str]
    techniques: list[str]
    pins: list[dict]


def alert_key(rule_id: str, client: str, entities: Mapping[str, str]) -> str:
    """What makes repeat detections one alert: the rule, the client and the entities (field and value)."""
    return json.dumps([rule_id, client, sorted(entities.items())])


_SET_META = "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")

    def migrate(self) -> None:
        with self._lock:
            for statement in SCHEMA:
                self._conn.execute(statement)

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def query(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- what the simulator remembers between runs ------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        rows = self.query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self.execute(_SET_META, (key, value))

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """The statements inside run as one transaction: all of them, or none."""
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def set_metas(self, values: Mapping[str, str]) -> None:
        """Write several meta values in one transaction: all of them, or none."""
        with self.transaction():
            for key, value in values.items():
                self.execute(_SET_META, (key, value))

    # --- the data budget: bytes sent to Splunk per license day ------------------------------------------------
    def ledger_used(self, day: str) -> int:
        rows = self.query("SELECT bytes FROM ledger WHERE day = ?", (day,))
        return rows[0][0] if rows else 0

    def ledger_add(self, day: str, nbytes: int) -> None:
        self.execute("INSERT INTO ledger (day, bytes) VALUES (?, ?) "
                     "ON CONFLICT(day) DO UPDATE SET bytes = bytes + excluded.bytes", (day, nbytes))

    # --- shifts ----------------------------------------------------------------------------------------------
    def create_shift(self, started_at: datetime, planned_end: datetime, tier: int, length_min: int) -> int:
        return self.execute("INSERT INTO shifts (started_at, planned_end, tier, length_min) VALUES (?, ?, ?, ?)",
                            (ts(started_at), ts(planned_end), tier, length_min)).lastrowid

    def shift(self, shift_id: int) -> ShiftRecord:
        rows = self.query(f"{_SHIFT} WHERE id = ?", (shift_id,))
        if not rows:
            raise KeyError(f"no shift {shift_id}")
        return _shift(rows[0])

    def active_shift(self) -> ShiftRecord | None:
        rows = self.query(f"{_SHIFT} WHERE status = 'active' ORDER BY id DESC LIMIT 1")
        return _shift(rows[0]) if rows else None

    def recent_shifts(self, limit: int = 10) -> list[ShiftRecord]:
        return [_shift(r) for r in self.query(f"{_SHIFT} ORDER BY id DESC LIMIT ?", (limit,))]

    def end_shift_record(self, shift_id: int, at: datetime) -> None:
        self.execute("UPDATE shifts SET ended_at = ?, status = 'ended' WHERE id = ?", (ts(at), shift_id))

    # --- incidents and their answer key ----------------------------------------------------------------------
    def add_incident(self, plan: IncidentPlan, shift_id: int) -> None:
        """Keep a planned incident, its stages and its Intel entries: all of them, or none."""
        with self.transaction():
            self.execute("INSERT INTO incidents (id, shift_id, family_id, is_twin, client, tier, plan_seed, start_at, "
                         "latest_end, end_at, truth) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (plan.incident_id, shift_id, plan.family_id, int(plan.is_twin), plan.client, plan.tier,
                          plan.plan_seed, ts(plan.start), ts(plan.latest_end), ts(plan.latest_end),
                          _truth_json(plan.truth)))
            for stage in plan.stages:
                self.execute("INSERT INTO stages (incident_id, seq, at, planned_at, name, techniques, entities) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?)",
                             (plan.incident_id, stage.seq, ts(stage.at), ts(stage.at), stage.name,
                              json.dumps(list(stage.techniques)), json.dumps(sorted(stage.entities))))
            for entry in plan.intel:
                self.intel_put(entry)

    def incident(self, incident_id: str) -> IncidentRecord:
        rows = self.query(f"{_INCIDENT} WHERE id = ?", (incident_id,))
        if not rows:
            raise KeyError(f"no incident {incident_id}")
        return self._incident(rows[0])

    def incidents_for_shift(self, shift_id: int) -> list[IncidentRecord]:
        return [self._incident(r) for r in self.query(f"{_INCIDENT} WHERE shift_id = ? ORDER BY start_at, id",
                                                      (shift_id,))]

    def active_incidents(self) -> list[IncidentRecord]:
        return [self._incident(r) for r in self.query(f"{_INCIDENT} WHERE status = 'active' ORDER BY start_at, id")]

    def incidents_between(self, client: str, start: datetime, end: datetime) -> list[IncidentRecord]:
        """A client's incidents, of any shift and status, that were under way at some point from start to end."""
        return [self._incident(r) for r in self.query(
            f"{_INCIDENT} WHERE client = ? AND start_at <= ? AND end_at >= ? ORDER BY start_at, id",
            (client, ts(end), ts(start)))]

    def key_events(self, incident_id: str) -> list[KeyEvent]:
        return [KeyEvent(from_ts(at), host, source, description, spl) for at, host, source, description, spl in
                self.query("SELECT at, host, source, description, spl FROM key_events WHERE incident_id = ? "
                           "ORDER BY at, seq, ordinal", (incident_id,))]

    def planned_times(self, incident_id: str) -> dict[int, datetime]:
        """Each stage's time as first planned, before any pause moved it: a restart checks its new plan against
        them."""
        return {seq: from_ts(at) for seq, at in self.query("SELECT seq, planned_at FROM stages WHERE incident_id = ?",
                                                           (incident_id,))}

    def _incident(self, row: tuple) -> IncidentRecord:
        incident_id, shift_id, family_id, is_twin, client, tier, plan_seed, start_at, latest_end, end_at, status, \
            truth = row
        stages = [StageRecord(seq, from_ts(at), name, stage_status, tuple(json.loads(techniques)),
                              frozenset(json.loads(entities)))
                  for seq, at, name, stage_status, techniques, entities in self.query(
                      "SELECT seq, at, name, status, techniques, entities FROM stages WHERE incident_id = ? "
                      "ORDER BY seq", (incident_id,))]
        return IncidentRecord(incident_id, shift_id, family_id, bool(is_twin), client, tier, plan_seed,
                              from_ts(start_at), from_ts(latest_end), from_ts(end_at), status,
                              _truth(truth, self.key_events(incident_id)), stages)

    # --- the incident runner's bookkeeping -------------------------------------------------------------------
    def planned_stages(self, start: datetime, end: datetime) -> list[tuple[str, int, datetime]]:
        """(incident id, seq, at) of the planned stages with start <= at < end, oldest first."""
        return [(incident_id, seq, from_ts(at)) for incident_id, seq, at in self.query(
            "SELECT incident_id, seq, at FROM stages WHERE status = 'planned' AND at >= ? AND at < ? "
            "ORDER BY at, incident_id, seq", (ts(start), ts(end)))]

    def held_before(self, end: datetime) -> list[HeldEvent]:
        """Held events stamped before end, oldest first."""
        return [HeldEvent(incident_id, seq, _event(event), None if ordinal is None else (ordinal, description),
                          held_id)
                for held_id, incident_id, seq, event, ordinal, description in self.query(
                    "SELECT id, incident_id, seq, event, key_ordinal, key_description FROM pending_events "
                    "WHERE at < ? ORDER BY at, id", (ts(end),))]

    def record_sent(self, ran: Iterable[tuple[str, int]], held: Iterable[HeldEvent], released: Iterable[int],
                    keys: Iterable[tuple[str, int, int, KeyEvent]]) -> None:
        """What a window of incident events changed, once Splunk took it: the stages that ran, the events held for
        later, the held events that went out, and key events with their final searches. All of it, or none. Events
        held for an incident that has ended meanwhile are dropped."""
        with self.transaction():
            for incident_id, seq in ran:
                self.execute("UPDATE stages SET status = 'ran' WHERE incident_id = ? AND seq = ?", (incident_id, seq))
            for h in held:
                self.execute("INSERT INTO pending_events (incident_id, seq, at, event, key_ordinal, key_description) "
                             "SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS "
                             "(SELECT 1 FROM incidents WHERE id = ? AND status = 'active')",
                             (h.incident_id, h.seq, ts(h.event.time), _event_json(h.event), *(h.key or (None, None)),
                              h.incident_id))
            for held_id in released:
                self.execute("DELETE FROM pending_events WHERE id = ?", (held_id,))
            for incident_id, seq, ordinal, k in keys:
                self.execute("INSERT OR REPLACE INTO key_events (incident_id, seq, ordinal, at, host, source, "
                             "description, spl) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (incident_id, seq, ordinal, ts(k.at), k.host, k.source, k.description, k.spl))

    def move_planned(self, start: datetime, gap: timedelta) -> None:
        """A pause from start: planned stages at or after it, those incidents' end and the active shift's planned
        end move later by gap, and the shift counts gap as paused."""
        with self.transaction():
            moved = self.query("SELECT incident_id, seq, at FROM stages WHERE status = 'planned' AND at >= ?",
                               (ts(start),))
            for incident_id, seq, at in moved:
                self.execute("UPDATE stages SET at = ? WHERE incident_id = ? AND seq = ?",
                             (ts(from_ts(at) + gap), incident_id, seq))
            for incident_id in {incident_id for incident_id, _, _ in moved}:
                (end_at,), = self.query("SELECT end_at FROM incidents WHERE id = ?", (incident_id,))
                self.execute("UPDATE incidents SET end_at = ? WHERE id = ?", (ts(from_ts(end_at) + gap), incident_id))
            shift = self.active_shift()
            if shift is not None:
                self.execute("UPDATE shifts SET planned_end = ?, paused_seconds = paused_seconds + ? WHERE id = ?",
                             (ts(shift.planned_end + gap), gap.total_seconds(), shift.id))

    def end_incidents(self, incident_ids: Iterable[str]) -> None:
        """Stop incidents: their planned stages are skipped, their held events dropped."""
        with self.transaction():
            for incident_id in incident_ids:
                self.execute("UPDATE stages SET status = 'skipped' WHERE incident_id = ? AND status = 'planned'",
                             (incident_id,))
                self.execute("DELETE FROM pending_events WHERE incident_id = ?", (incident_id,))
                self.execute("UPDATE incidents SET status = 'ended' WHERE id = ?", (incident_id,))

    # --- containment (Phase 2): the analyst's response actions -----------------------------------------------
    def add_containment(self, incident_id: str, entity: str, kind: str, action: str, at: datetime,
                        shift_id: int | None = None) -> None:
        """Record one response action the analyst took against an incident's entity."""
        self.execute("INSERT INTO containment (shift_id, incident_id, entity, kind, action, at) "
                     "VALUES (?, ?, ?, ?, ?, ?)", (shift_id, incident_id, entity, kind, action, ts(at)))

    def containments_for_incident(self, incident_id: str) -> list[ContainmentAction]:
        """Every containment recorded against this incident, oldest first."""
        return [ContainmentAction(incident_id, entity, kind, action, from_ts(at)) for entity, kind, action, at in
                self.query("SELECT entity, kind, action, at FROM containment WHERE incident_id = ? ORDER BY at, id",
                           (incident_id,))]

    def mark_stage_prevented(self, incident_id: str, seq: int) -> None:
        """Flag a stage the runner suppressed because a containment covered it, for grading and the debrief."""
        self.execute("UPDATE stages SET status = 'prevented' WHERE incident_id = ? AND seq = ?", (incident_id, seq))

    # --- Intel: what the built-in reputation page knows ------------------------------------------------------
    def intel_put(self, entry: IntelEntry) -> None:
        self.execute("INSERT OR REPLACE INTO intel (indicator, kind, verdict, summary, tags, first_seen, country) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (entry.indicator, entry.kind, entry.verdict, entry.summary, json.dumps(list(entry.tags)),
                      entry.first_seen.isoformat() if entry.first_seen else None, entry.country))

    def intel_get(self, indicator: str) -> IntelEntry | None:
        rows = self.query("SELECT indicator, kind, verdict, summary, tags, first_seen, country FROM intel "
                          "WHERE indicator = ?", (indicator,))
        if not rows:
            return None
        found, kind, verdict, summary, tags, first_seen, country = rows[0]
        return IntelEntry(found, kind, verdict, summary, tuple(json.loads(tags)),
                          date.fromisoformat(first_seen) if first_seen else None, country)


    # --- alerts and the rule runs that raise them ------------------------------------------------------------------
    def open_alert(self, rule_id: str, client: str, entities: Mapping[str, str],
                   seen_since: datetime) -> AlertRecord | None:
        """The alert a repeat detection merges into: same rule, client and entities, not closed, and last seen at or
        after seen_since."""
        rows = self.query(f"{_ALERT} WHERE dedup_key = ? AND status NOT IN {CLOSED} AND last_seen >= ? "
                          "ORDER BY last_seen DESC, id DESC LIMIT 1",
                          (alert_key(rule_id, client, entities), ts(seen_since)))
        return _alert(rows[0]) if rows else None

    def alert_through(self, rule_id: str, client: str, entities: Mapping[str, str],
                      last_seen: datetime) -> AlertRecord | None:
        """The latest alert, whatever its status, for the same rule, client and entities whose activity runs to
        last_seen or later: a detection last seen then brings nothing it doesn't already show."""
        rows = self.query(f"{_ALERT} WHERE dedup_key = ? AND last_seen >= ? ORDER BY last_seen DESC, id DESC LIMIT 1",
                          (alert_key(rule_id, client, entities), ts(last_seen)))
        return _alert(rows[0]) if rows else None

    def upsert_alert(self, alert: AlertRecord) -> tuple[int, bool]:
        """Store a new alert (id None), or the new span, count, search and incident of a stored one. Returns the
        alert's id and whether it is new."""
        if alert.id is None:
            cursor = self.execute(
                "INSERT INTO alerts (rule_id, severity, client, title, entities, dedup_key, first_seen, last_seen, count, "
                "spl, earliest, latest, link, status, incident_id, case_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (alert.rule_id, alert.severity, alert.client, alert.title, json.dumps(alert.entities),
                 alert_key(alert.rule_id, alert.client, alert.entities), ts(alert.first_seen), ts(alert.last_seen),
                 alert.count, alert.spl, alert.earliest, alert.latest, alert.link, alert.status, alert.incident_id,
                 alert.case_id, ts(alert.created_at or utcnow())))
            return cursor.lastrowid, True
        cursor = self.execute("UPDATE alerts SET first_seen = ?, last_seen = ?, count = ?, spl = ?, earliest = ?, "
                              "latest = ?, link = ?, incident_id = ? WHERE id = ?",
                              (ts(alert.first_seen), ts(alert.last_seen), alert.count, alert.spl, alert.earliest,
                               alert.latest, alert.link, alert.incident_id, alert.id))
        if cursor.rowcount == 0:
            raise KeyError(f"no alert {alert.id}")
        return alert.id, False

    def alerts(self, status: str | None = None, client: str | None = None) -> list[AlertRecord]:
        """Alerts, newest activity first, optionally of one status or client."""
        where, params = [], []
        for column, value in (("status", status), ("client", client)):
            if value is not None:
                where.append(f"{column} = ?")
                params.append(value)
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        return [_alert(r) for r in self.query(f"{_ALERT}{clause} ORDER BY first_seen DESC, id DESC", tuple(params))]

    def alert(self, alert_id: int) -> AlertRecord:
        rows = self.query(f"{_ALERT} WHERE id = ?", (alert_id,))
        if not rows:
            raise KeyError(f"no alert {alert_id}")
        return _alert(rows[0])

    def set_alert_status(self, alert_id: int, status: str) -> None:
        if status not in ALERT_STATUSES:
            raise ValueError(f"alert status {status!r} isn't one of {', '.join(ALERT_STATUSES)}")
        if self.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)).rowcount == 0:
            raise KeyError(f"no alert {alert_id}")

    def record_rule_run(self, rule_id: str, ok: bool, error: str | None, rows: int, at: datetime) -> None:
        """Note one run of a rule; each rule keeps its last RULE_RUNS_KEPT runs."""
        with self.transaction():
            self.execute("INSERT INTO rule_runs (rule_id, at, ok, error, rows) VALUES (?, ?, ?, ?, ?)",
                         (rule_id, ts(at), int(ok), error, rows))
            self.execute("DELETE FROM rule_runs WHERE rule_id = ? AND id NOT IN "
                         "(SELECT id FROM rule_runs WHERE rule_id = ? ORDER BY id DESC LIMIT ?)",
                         (rule_id, rule_id, RULE_RUNS_KEPT))

    def last_rule_runs(self) -> dict[str, RuleRun]:
        """Each rule's latest run."""
        return {rule_id: RuleRun(rule_id, from_ts(at), bool(ok), error, rows) for rule_id, at, ok, error, rows in
                self.query("SELECT rule_id, at, ok, error, rows FROM rule_runs WHERE id IN "
                           "(SELECT MAX(id) FROM rule_runs GROUP BY rule_id)")}

    # --- cases ------------------------------------------------------------------------------------------------
    def create_case(self, title: str, alert_ids: Iterable[int], shift_id: int | None) -> int:
        """Open a case over some alerts; each alert points at the case and moves from 'new' to 'triaged'."""
        with self.transaction():
            case_id = self.execute("INSERT INTO cases (title, shift_id, created_at) VALUES (?, ?, ?)",
                                   (title, shift_id, ts(utcnow()))).lastrowid
            for alert_id in alert_ids:
                self._link_alert(case_id, alert_id)
        return case_id

    def _link_alert(self, case_id: int, alert_id: int) -> None:
        changed = self.execute(
            "UPDATE alerts SET case_id = ?, status = CASE WHEN status = 'new' THEN 'triaged' ELSE status END "
            "WHERE id = ?", (case_id, alert_id)).rowcount
        if changed == 0:
            raise KeyError(f"no alert {alert_id}")

    def link_alert(self, case_id: int, alert_id: int) -> None:
        with self.transaction():
            self._link_alert(case_id, alert_id)

    def case(self, case_id: int) -> CaseRecord:
        rows = self.query(f"{_CASE} WHERE id = ?", (case_id,))
        if not rows:
            raise KeyError(f"no case {case_id}")
        return self._case(rows[0])

    def cases(self) -> list[CaseRecord]:
        return [self._case(r) for r in self.query(f"{_CASE} ORDER BY created_at DESC, id DESC")]

    def _case(self, row: tuple) -> CaseRecord:
        case_id, title, shift_id, created_at, closed_at, verdict, initial_access, how_far, notes, hints = row
        scope = self.query("SELECT kind, value FROM case_scope WHERE case_id = ? ORDER BY rowid", (case_id,))
        return CaseRecord(
            case_id, title, shift_id, from_ts(created_at), from_ts(closed_at) if closed_at else None, verdict,
            initial_access, how_far, notes, hints,
            [r[0] for r in self.query("SELECT id FROM alerts WHERE case_id = ? ORDER BY id", (case_id,))],
            [v for k, v in scope if k == "user"], [v for k, v in scope if k == "host"],
            [r[0] for r in self.query("SELECT tid FROM case_techniques WHERE case_id = ? ORDER BY rowid", (case_id,))],
            [{"url": u, "note": n} for u, n in
             self.query("SELECT url, note FROM case_pins WHERE case_id = ? ORDER BY rowid", (case_id,))])

    def update_case(self, case_id: int, **fields: object) -> None:
        unknown = set(fields) - set(CASE_UPDATABLE)
        if unknown:
            raise ValueError(f"a case has no field {', '.join(sorted(unknown))}")
        if not fields:
            return
        values = [ts(v) if isinstance(v, datetime) else v for v in fields.values()]
        clause = ", ".join(f"{name} = ?" for name in fields)
        if self.execute(f"UPDATE cases SET {clause} WHERE id = ?", (*values, case_id)).rowcount == 0:
            raise KeyError(f"no case {case_id}")

    def add_scope(self, case_id: int, kind: str, value: str) -> None:
        if kind not in ("user", "host"):
            raise ValueError(f"scope kind {kind!r} isn't 'user' or 'host'")
        self.execute("INSERT INTO case_scope (case_id, kind, value) VALUES (?, ?, ?)", (case_id, kind, value))

    def add_technique(self, case_id: int, tid: str) -> None:
        self.execute("INSERT INTO case_techniques (case_id, tid) VALUES (?, ?)", (case_id, tid))

    def add_pin(self, case_id: int, url: str, note: str) -> None:
        self.execute("INSERT INTO case_pins (case_id, url, note) VALUES (?, ?, ?)", (case_id, url, note or ""))

    def close_case(self, case_id: int, verdict: str, initial_access: str | None, how_far: str,
                   at: datetime) -> None:
        if verdict not in CASE_VERDICTS:
            raise ValueError(f"verdict {verdict!r} isn't one of {', '.join(CASE_VERDICTS)}")
        if how_far not in HOW_FAR:
            raise ValueError(f"how_far {how_far!r} isn't one of {', '.join(HOW_FAR)}")
        if self.execute("UPDATE cases SET verdict = ?, initial_access = ?, how_far = ?, closed_at = ? WHERE id = ?",
                        (verdict, initial_access or None, how_far, ts(at), case_id)).rowcount == 0:
            raise KeyError(f"no case {case_id}")

    def save_grade(self, case_id: int, grade: "CaseGrade") -> None:
        from dataclasses import asdict
        self.execute("INSERT INTO grades (case_id, grade) VALUES (?, ?) "
                     "ON CONFLICT(case_id) DO UPDATE SET grade = excluded.grade", (case_id, json.dumps(asdict(grade))))

    def grade(self, case_id: int) -> "CaseGrade | None":
        from siemsim.grading.grade import CaseGrade
        rows = self.query("SELECT grade FROM grades WHERE case_id = ?", (case_id,))
        return CaseGrade(**json.loads(rows[0][0])) if rows else None


_CASE = ("SELECT id, title, shift_id, created_at, closed_at, verdict, initial_access, how_far, notes, hints_used "
         "FROM cases")
_ALERT = ("SELECT id, rule_id, severity, client, title, entities, first_seen, last_seen, count, spl, earliest, latest, "
          "link, status, incident_id, case_id, created_at FROM alerts")
_SHIFT = "SELECT id, started_at, planned_end, ended_at, tier, length_min, paused_seconds, status FROM shifts"
_INCIDENT = ("SELECT id, shift_id, family_id, is_twin, client, tier, plan_seed, start_at, latest_end, end_at, status, "
             "truth FROM incidents")


def _alert(row: tuple) -> AlertRecord:
    (alert_id, rule_id, severity, client, title, entities, first_seen, last_seen, count, spl, earliest, latest, link,
     status, incident_id, case_id, created_at) = row
    return AlertRecord(alert_id, rule_id, severity, client, title, json.loads(entities), from_ts(first_seen),
                       from_ts(last_seen), count, spl, earliest, latest, link, status, incident_id, case_id,
                       from_ts(created_at))


def _shift(row: tuple) -> ShiftRecord:
    shift_id, started_at, planned_end, ended_at, tier, length_min, paused_seconds, status = row
    return ShiftRecord(shift_id, from_ts(started_at), from_ts(planned_end), from_ts(ended_at) if ended_at else None,
                       tier, length_min, paused_seconds, status)


def _truth_json(truth: IncidentTruth) -> str:
    """The answer key without its key events, which have a table of their own."""
    return json.dumps({"family_id": truth.family_id, "title": truth.title, "expected_verdict": truth.expected_verdict,
                       "client": truth.client, "users": sorted(truth.users), "hosts": sorted(truth.hosts),
                       "external": sorted(truth.external), "initial_access": truth.initial_access,
                       "techniques": truth.techniques, "explanation": truth.explanation,
                       "ideal_response": truth.ideal_response, "hints": truth.hints})


def _truth(text: str, key_events: list[KeyEvent]) -> IncidentTruth:
    d = json.loads(text)
    return IncidentTruth(d["family_id"], d["title"], d["expected_verdict"], d["client"], users=set(d["users"]),
                         hosts=set(d["hosts"]), external=set(d["external"]), initial_access=d["initial_access"],
                         techniques=d["techniques"], key_events=key_events, explanation=d["explanation"],
                         ideal_response=d["ideal_response"], hints=d["hints"])


def _event_json(event: Event) -> str:
    return json.dumps({"time": ts(event.time), "index": event.index, "sourcetype": event.sourcetype,
                       "source": event.source, "host": event.host, "client": event.client, "raw": event.raw})


def _event(text: str) -> Event:
    d = json.loads(text)
    return Event(from_ts(d.pop("time")), **d)
