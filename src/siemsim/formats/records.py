"""Per-host, per-channel event record numbers, which Windows increments for every event it writes."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace

from siemsim.formats.event import EventGroup


class RecordCounter:
    def __init__(self, counts: dict[str, int] | None = None):
        self._counts = dict(counts or {})

    def next(self, host: str, channel: str) -> int:
        key = f"{host}|{channel}"
        self._counts[key] = self._counts.get(key, 0) + 1
        return self._counts[key]

    def to_dict(self) -> dict[str, int]:
        return dict(self._counts)

    @classmethod
    def from_dict(cls, counts: dict[str, int]) -> RecordCounter:
        return cls(counts)


_RECORD = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
_CHANNEL = re.compile(r"<Channel>([^<]*)</Channel>")


def renumber(groups: list[EventGroup]) -> list[EventGroup]:
    """Deal each host's and channel's record numbers out again among these Windows events in time order. The
    numbers stay the same set, so no gaps open; they now climb with time even where groups overlap, as they do
    when Windows writes events."""
    found: dict[tuple[str, str], list[tuple]] = defaultdict(list)
    for g, grp in enumerate(groups):
        for i, event in enumerate(grp.events):
            if event.sourcetype == "XmlWinEventLog":
                key = (event.host, _CHANNEL.search(event.raw).group(1))
                found[key].append((event.time, int(_RECORD.search(event.raw).group(1)), g, i))
    changes: dict[int, dict[int, int]] = defaultdict(dict)
    for items in found.values():
        for (_, record, g, i), number in zip(sorted(items), sorted(r for _, r, _, _ in items)):
            if number != record:
                changes[g][i] = number
    if not changes:
        return groups
    out = list(groups)
    for g, numbers in changes.items():
        out[g] = replace(groups[g], events=tuple(
            replace(e, raw=_RECORD.sub(f"<EventRecordID>{numbers[i]}</EventRecordID>", e.raw, count=1))
            if i in numbers else e for i, e in enumerate(groups[g].events)))
    return out
