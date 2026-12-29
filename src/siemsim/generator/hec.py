"""Deliver events to Splunk's HTTP Event Collector (HEC)."""
from __future__ import annotations

import json
import logging
import time
from typing import Iterator, Protocol, Sequence

import httpx

from siemsim.formats.event import Event

log = logging.getLogger(__name__)

ATTEMPTS = 3
RETRY_DELAYS = (0.5, 2.0)  # seconds to wait before the 2nd and 3rd attempts
RETRYABLE = {500, 502, 503, 504}
HEALTH_POLL_SECONDS = 2.0


class HecError(RuntimeError):
    """HEC refused or never accepted a batch."""


class EventSink(Protocol):
    def wait_ready(self, timeout_s: float) -> bool: ...

    def send(self, events: Sequence[Event]) -> int: ...


def encode(event: Event) -> str:
    """One HEC event object. `time` is epoch seconds with exactly 3 decimals."""
    rest = json.dumps(
        {
            "host": event.host,
            "source": event.source,
            "sourcetype": event.sourcetype,
            "index": event.index,
            "event": event.raw,
            "fields": {"client": event.client},
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return '{"time":%.3f,%s' % (event.time.timestamp(), rest[1:])


class HecClient:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        batch_max_events: int = 500,
        batch_max_bytes: int = 900_000,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._http = httpx.Client(
            base_url=url,
            headers={"Authorization": f"Splunk {token}"},
            timeout=timeout,
            transport=transport,
        )
        self.batch_max_events = batch_max_events
        self.batch_max_bytes = batch_max_bytes

    def wait_ready(self, timeout_s: float) -> bool:
        """Poll HEC's health endpoint until it answers 200, or give up after timeout_s."""
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                if self._http.get("/services/collector/health").status_code == 200:
                    return True
            except httpx.HTTPError as exc:
                log.debug("HEC not reachable yet: %s", exc)
            if time.monotonic() >= deadline:
                return False
            time.sleep(HEALTH_POLL_SECONDS)

    def send(self, events: Sequence[Event]) -> int:
        """Send every event; returns the bytes of _raw sent. Raises HecError if a batch fails."""
        sent = 0
        for body, nbytes in self._batches(events):
            self._post(body)
            sent += nbytes
        return sent

    def _batches(self, events: Sequence[Event]) -> Iterator[tuple[str, int]]:
        lines: list[str] = []
        size = raw = 0
        for event in events:
            line = encode(event)
            n = len(line.encode("utf-8")) + 1
            if lines and (len(lines) >= self.batch_max_events or size + n > self.batch_max_bytes):
                yield "\n".join(lines), raw
                lines, size, raw = [], 0, 0
            lines.append(line)
            size += n
            raw += len(event.raw.encode("utf-8"))
        if lines:
            yield "\n".join(lines), raw

    def _post(self, body: str) -> None:
        problem = "no attempt made"
        for attempt in range(ATTEMPTS):
            if attempt:
                time.sleep(RETRY_DELAYS[attempt - 1])
            try:
                resp = self._http.post("/services/collector/event", content=body.encode("utf-8"))
            except httpx.HTTPError as exc:
                problem = f"HEC unreachable: {exc}"
                continue
            if resp.status_code == 200:
                return
            problem = f"HEC answered {resp.status_code}: {resp.text[:300]}"
            if resp.status_code not in RETRYABLE:
                break
        raise HecError(problem)
