import os
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INDEXES = ("wineventlog", "sysmon", "firewall", "o365")
# The test overlay publishes HEC and the REST API for the other end-to-end tests; keep it on. Constrained build
# environments can add their own override (a proxy's certificate, say) through SIEMSIM_E2E_COMPOSE.
DEFAULT_FILES = "-f docker-compose.yml -f docker-compose.dev.yml"
# Forget where the generator got to, so it starts as on a new PC: it backfills the last 24 hours (within its own
# daily budget, which it still remembers), and every index gets data whatever the time of day in the world.
FIRST_START = ("from siemsim.db import Store; s = Store('/data/siemsim.db'); s.migrate(); "
               "s.execute(\"DELETE FROM meta WHERE key = 'watermark'\")")


def compose(files, *args, timeout):
    run = subprocess.run(["docker", "compose", *files, *args], cwd=REPO, capture_output=True, text=True,
                         timeout=timeout)
    assert run.returncode == 0, run.stderr[-3000:]


@pytest.mark.splunk
def test_compose_streams_logs(search):
    files = os.environ.get("SIEMSIM_E2E_COMPOSE", DEFAULT_FILES).split()
    compose(files, "build", "sim", timeout=1800)
    compose(files, "run", "--rm", "--no-deps", "sim", "python", "-c", FIRST_START, timeout=300)
    started = int(time.time())
    compose(files, "up", "-d", "--build", timeout=1800)
    try:
        spl = f"| tstats count where index IN ({','.join(INDEXES)}) _index_earliest={started} by index"
        deadline, counts = time.monotonic() + 600, {}
        while time.monotonic() < deadline:
            counts = {r["index"]: int(r["count"]) for r in search.export(spl, started - 25 * 3600, "+1h")}
            if all(counts.get(i, 0) > 0 for i in INDEXES):
                break
            time.sleep(10)
        assert all(counts.get(i, 0) > 0 for i in INDEXES), counts
    finally:  # don't leave a second generator filling this Splunk's daily license
        subprocess.run(["docker", "compose", *files, "stop", "sim"], cwd=REPO, capture_output=True, timeout=300)
