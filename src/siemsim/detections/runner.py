"""Run the detection rules on their schedules through Splunk's search API and turn their results into alerts.

Each run searches the rule's lookback, ending lag_seconds ago so events still being indexed aren't missed. Each
result row is one detection: a repeat of an open alert's rule, client and entities within twice the rule's lookback
updates that alert; a repeat that a closed alert already runs through is dropped, so closing an alert ends the
activity it shows until that activity carries on; anything else raises a new one. Merging never looks at the
incidents, which the trainee can't see: a second alert for the same rule and entities would give an attack away.
"""
import logging
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from siemsim.db import AlertRecord, Store
from siemsim.detections.rules import REQUIRED_COLUMNS, Rule, load_rules
from siemsim.grading.matching import IncidentMatcher
from siemsim.splunk.search import SplunkSearch, SplunkSearchError, search_link
from siemsim.timeutil import utcnow

log = logging.getLogger(__name__)


class _BadResults(Exception):
    """The search ran, but its results don't hold what an alert needs."""


@dataclass(frozen=True)
class _Detection:
    client: str
    entities: dict[str, str]
    first_seen: datetime
    last_seen: datetime


def drilldown(spl: str, client: str, entities: Mapping[str, str]) -> str:
    """The rule's search narrowed to one alert: its results filtered to the alert's client and entities."""
    terms = " ".join(f'{field}="{_quoted(value)}"' for field, value in (("client", client), *entities.items()))
    return f"{spl} | search {terms}"


def _quoted(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


class DetectionRunner:
    def __init__(self, rules_dir: Path, search: SplunkSearch, store: Store, matcher: IncidentMatcher, web_base: str,
                 *, clock: Callable[[], datetime] = utcnow, lag_seconds: int = 60, max_rows: int = 200) -> None:
        self.rules_dir = Path(rules_dir)
        self.search = search
        self.store = store
        self.matcher = matcher
        self.web_base = web_base
        self.clock = clock
        self.lag = timedelta(seconds=lag_seconds)
        self.max_rows = max_rows
        self.rules: list[Rule] = []  # as of the last check
        self.errors: list[str] = []  # files that aren't usable rules, as of the last check
        self._said: dict[str, str] = {}  # rule id -> the failure last logged for it
        self._splunk_down = False

    def run_due(self) -> int:
        """Run every rule whose schedule has come round; returns how many new alerts they raised. The rule files are
        read again first, so an added or edited rule applies from the next check."""
        self.rules, errors = load_rules(self.rules_dir)
        for error in errors:
            if error not in self.errors:
                log.warning("detection rule file not used: %s", error)
        self.errors = errors
        now = self.clock()
        last = self.store.last_rule_runs()
        raised = 0
        for rule in self.rules:
            run = last.get(rule.id)
            if run is not None and now - run.at < timedelta(minutes=rule.schedule_minutes):
                continue
            try:
                raised += self._run(rule, now)
            except httpx.ReadTimeout:
                # Splunk answered but this one search ran past the client timeout — usually a heavy user-written
                # rule. Fail just this rule and carry on; it is not Splunk being unreachable.
                self._failed(rule, now, "timed out: the search took too long", 0)
            except httpx.HTTPError as exc:
                if not self._splunk_down:
                    log.warning("Splunk didn't answer the detection searches (%s); trying again at the next check", exc)
                self._splunk_down = True
                return raised
            except Exception as exc:  # one rule's odd results mustn't stop the others
                log.exception("detection rule %s failed unexpectedly", rule.id)
                self.store.record_rule_run(rule.id, False, f"{type(exc).__name__}: {exc}", 0, now)
        if self._splunk_down:
            log.info("Splunk answers the detection searches again")
        self._splunk_down = False
        return raised

    def _run(self, rule: Rule, now: datetime) -> int:
        latest = now - self.lag
        span = ((latest - timedelta(minutes=rule.lookback_minutes)).timestamp(), latest.timestamp())
        try:
            rows = self.search.export(rule.spl, *span, max_rows=self.max_rows)
        except SplunkSearchError as exc:
            return self._failed(rule, now, str(exc), 0)
        try:
            detections = [self._detection(rule, row) for row in rows]
        except _BadResults as exc:
            return self._failed(rule, now, str(exc), len(rows))
        if len(rows) >= self.max_rows:
            log.warning("detection rule %s returned %d rows, the most one run reads; any more were dropped", rule.id,
                        len(rows))
        raised = sum(self._raise(rule, d, span, now) for d in detections)
        self.store.record_rule_run(rule.id, True, None, len(rows), now)
        self._said.pop(rule.id, None)
        return raised

    def _failed(self, rule: Rule, now: datetime, error: str, rows: int) -> int:
        self.store.record_rule_run(rule.id, False, error, rows, now)
        if self._said.get(rule.id) != error:
            log.warning("detection rule %s failed: %s", rule.id, error)
            self._said[rule.id] = error
        return 0

    def _detection(self, rule: Rule, row: Mapping) -> _Detection:
        columns = (*REQUIRED_COLUMNS, *rule.entity_fields)
        missing = [c for c in columns if row.get(c) in (None, "", [])]
        if missing:
            raise _BadResults(f"its results have no {', '.join(missing)}: a rule's search must output client, "
                              f"first_seen and last_seen (epoch seconds) and each of its entity_fields "
                              f"({', '.join(rule.entity_fields)})")
        values = {c: _one(row[c], c) for c in columns}
        clients = {c.key for c in (self.matcher.world.msp, *self.matcher.world.clients)}
        if values["client"] not in clients:
            raise _BadResults(f"client {values['client']!r} isn't one of {', '.join(sorted(clients))}")
        first, last = _epoch(values["first_seen"], "first_seen"), _epoch(values["last_seen"], "last_seen")
        return _Detection(values["client"], {f: values[f] for f in rule.entity_fields}, min(first, last),
                          max(first, last))

    def _raise(self, rule: Rule, d: _Detection, span: tuple[float, float], now: datetime) -> int:
        incident = self.matcher.match(d.client, d.entities, d.first_seen, d.last_seen)
        spl = drilldown(rule.spl, d.client, d.entities)
        merge_since = d.first_seen - 2 * timedelta(minutes=rule.lookback_minutes)
        old = self.store.open_alert(rule.id, d.client, d.entities, merge_since)
        if old is None:
            if self.store.alert_through(rule.id, d.client, d.entities, d.last_seen) is not None:
                return 0  # closed, and nothing new since
            self.store.upsert_alert(AlertRecord(
                None, rule.id, rule.severity, d.client, rule.name, d.entities, d.first_seen, d.last_seen, 1, spl,
                *span, search_link(self.web_base, spl, *span), "new", incident, None, now))
            return 1
        earliest, latest = min(old.earliest, span[0]), max(old.latest, span[1])
        self.store.upsert_alert(replace(
            old, first_seen=min(old.first_seen, d.first_seen), last_seen=max(old.last_seen, d.last_seen),
            count=old.count + 1, spl=spl, earliest=earliest, latest=latest,
            link=search_link(self.web_base, spl, earliest, latest), incident_id=old.incident_id or incident))
        return 0


def _one(value: object, column: str) -> str:
    if isinstance(value, list):
        shown = ", ".join(map(str, value[:3])) + (", …" if len(value) > 3 else "")
        raise _BadResults(f"{column} has {len(value)} values in one row ({shown}); a row needs one per column: group "
                          f"by it (stats … by {column}) or take one (min, max, latest)")
    return str(value).strip()


def _epoch(text: str, column: str) -> datetime:
    try:
        seconds = float(text)
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds):
        raise _BadResults(f"{column} must be epoch seconds, as min(_time) and max(_time) give, not {text!r}")
    return datetime.fromtimestamp(seconds, tz=timezone.utc)
