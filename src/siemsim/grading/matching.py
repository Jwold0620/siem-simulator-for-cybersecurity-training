"""Which incident, if any, an alert belongs to: the link the debrief and grading follow from alerts to the truth."""
from collections.abc import Mapping
from datetime import datetime, timedelta

from siemsim.db import IncidentRecord, Store
from siemsim.grading.normalize import normalize_host, normalize_indicator, normalize_user
from siemsim.world.model import World

BEFORE = timedelta(minutes=5)  # an alert may start a little before the incident's first stage (clock skew, lookback)
AFTER = timedelta(minutes=30)  # and keep firing a while after its end (delayed logs, the rules' lookback)


class IncidentMatcher:
    def __init__(self, store: Store, world: World) -> None:
        self.store = store
        self.world = world

    def match(self, client: str, entities: Mapping[str, str], first_seen: datetime,
              last_seen: datetime | None = None) -> str | None:
        """The incident an alert belongs to: same client, active from 5 minutes before its start to 30 minutes after
        its end at some point between first_seen and last_seen, and sharing at least one entity with its truth
        (users, hosts or external indicators). The incident sharing the most entities wins; a tie goes to the one
        that started nearest first_seen."""
        candidates = self.store.incidents_between(client, first_seen - AFTER, (last_seen or first_seen) + BEFORE)
        best = None
        for incident in candidates:
            shared = self._shared(incident, client, entities)
            if shared:
                rank = (-shared, abs((incident.start_at - first_seen).total_seconds()), incident.id)
                best = min(best, rank) if best else rank
        return best[2] if best else None

    def _shared(self, incident: IncidentRecord, client: str, entities: Mapping[str, str]) -> int:
        truth = incident.truth
        external = {normalize_indicator(e) for e in truth.external}
        found = set()
        for value in entities.values():
            if (user := normalize_user(value, self.world, client)) in truth.users:
                found.add(("user", user))
            if (host := normalize_host(value, self.world)) in truth.hosts:
                found.add(("host", host))
            if (indicator := normalize_indicator(value)) in external:
                found.add(("external", indicator))
        return len(found)
