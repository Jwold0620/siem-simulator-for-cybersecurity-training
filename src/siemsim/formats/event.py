"""The unit every generator produces: one raw log line bound for one Splunk index."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

IDX_WIN = "wineventlog"
IDX_SYSMON = "sysmon"
IDX_FW = "firewall"
IDX_CLOUD = "o365"


@dataclass(frozen=True)
class Event:
    time: datetime  # tz-aware, UTC
    index: str
    sourcetype: str
    source: str
    host: str
    client: str
    raw: str


@dataclass(frozen=True)
class EventGroup:
    """Events that belong together (one action). The budget keeps or drops a group whole."""

    events: tuple[Event, ...]
    essential: bool = False


def raw_bytes(groups: Iterable[EventGroup]) -> int:
    """Bytes of _raw, which is what the Splunk license counts."""
    return sum(len(e.raw.encode("utf-8")) for g in groups for e in g.events)
