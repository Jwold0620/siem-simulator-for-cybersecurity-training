"""End-to-end fixtures: a running Splunk, reached through env vars. Tests skip when they're unset."""
import os
import time
from collections import Counter
from collections.abc import Sequence

import pytest

from siemsim.formats.event import Event

from siemsim.generator.hec import HecClient
from siemsim.splunk.search import SplunkSearch

ENV = ("SIEMSIM_E2E_HEC", "SIEMSIM_E2E_API", "SIEMSIM_E2E_TOKEN", "SIEMSIM_E2E_PASSWORD")


def e2e_env() -> dict[str, str]:
    missing = [k for k in ENV if not os.environ.get(k)]
    if missing:
        pytest.skip("Splunk end-to-end environment not set: " + ", ".join(missing))
    return {k: os.environ[k] for k in ENV}


@pytest.fixture(scope="session")
def hec() -> HecClient:
    env = e2e_env()
    client = HecClient(env["SIEMSIM_E2E_HEC"], env["SIEMSIM_E2E_TOKEN"])
    assert client.wait_ready(300), "HEC never became healthy"
    return client


@pytest.fixture(scope="session")
def search() -> SplunkSearch:
    env = e2e_env()
    client = SplunkSearch(env["SIEMSIM_E2E_API"], "admin", env["SIEMSIM_E2E_PASSWORD"])
    assert client.wait_ready(300), "Splunk's REST API never answered"
    return client


def wait_count(search: SplunkSearch, spl: str, expected: int, timeout_s: float = 90,
               earliest: str = "-30d", latest: str = "+1d") -> int:
    """Poll `<spl> | stats count` until it equals expected or time runs out; returns the last count."""
    deadline = time.monotonic() + timeout_s
    while True:
        rows = search.export(f"{spl} | stats count", earliest, latest)
        count = int(rows[0]["count"]) if rows else 0
        if count == expected or time.monotonic() >= deadline:
            return count
        time.sleep(2)


def wait_indexed(search: SplunkSearch, events: Sequence[Event], timeout_s: float = 90) -> None:
    """Wait until Splunk can search every event. Counting by second, other events in a span of days can't stand in
    for these."""
    spl = f"| tstats count where index IN ({', '.join(sorted({e.index for e in events}))}) by _time span=1s" \
          " | eval second=floor(_time)"
    sent = Counter(int(e.time.timestamp()) for e in events)
    deadline = time.monotonic() + timeout_s
    while True:
        found = {int(r["second"]): int(r["count"]) for r in
                 search.export(spl, min(sent), max(sent) + 1, max_rows=100_000)}
        missing = sum(max(0, n - found.get(second, 0)) for second, n in sent.items())
        if not missing:
            return
        assert time.monotonic() < deadline, f"Splunk hasn't indexed {missing} of the {len(events)} events"
        time.sleep(2)
