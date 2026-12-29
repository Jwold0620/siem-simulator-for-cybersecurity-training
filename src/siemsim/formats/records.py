"""Per-host, per-channel event record numbers, which Windows increments for every event it writes."""
from __future__ import annotations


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
