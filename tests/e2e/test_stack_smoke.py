"""Full-stack smoke test: bring the whole stack up, start a shift through the console, and prove an alert links to
an incident while no answer-key token ever reaches Splunk."""
import os
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from siemsim.engine.registry import load_builtin_families

REPO = Path(__file__).resolve().parents[2]
DEFAULT_FILES = "-f docker-compose.yml -f docker-compose.dev.yml"
CONSOLE = "http://127.0.0.1:8080"
READ_LINKED = ("from siemsim.db import Store; s = Store('/data/siemsim.db'); "
               "print(sum(1 for a in s.alerts() if a.incident_id))")
READ_INCIDENT_IDS = ("from siemsim.db import Store; s = Store('/data/siemsim.db'); "
                     "print(' '.join(i.id for i in s.active_incidents()))")


def _compose(files, *args, timeout):
    env = {**os.environ, "SIEMSIM_TEST_FIRST_INCIDENT_SECONDS": "60"}
    run = subprocess.run(["docker", "compose", *files, *args], cwd=REPO, capture_output=True, text=True,
                         timeout=timeout, env=env)
    assert run.returncode == 0, run.stderr[-3000:]
    return run


def _in_container(files, script):
    return _compose(files, "exec", "-T", "sim", "python", "-c", script, timeout=120).stdout.strip().splitlines()[-1]


@pytest.mark.splunk
def test_stack_smoke(search):
    files = os.environ.get("SIEMSIM_E2E_COMPOSE", DEFAULT_FILES).split()
    _compose(files, "up", "-d", "--build", timeout=1800)
    client = httpx.Client(trust_env=False, timeout=15)
    try:
        deadline = time.monotonic() + 300
        while True:
            try:
                if client.get(f"{CONSOLE}/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            assert time.monotonic() < deadline, "the console's /healthz never answered"
            time.sleep(3)

        started = client.post(f"{CONSOLE}/shift/start", data={"tier": 1, "length_min": 60}, follow_redirects=False)
        assert started.status_code in (303, 409), started.text[:300]  # 409 if a shift is already running

        deadline, linked = time.monotonic() + 600, 0
        while time.monotonic() < deadline:
            linked = int(_in_container(files, READ_LINKED))
            if linked >= 1:
                break
            time.sleep(15)
        assert linked >= 1, "no alert linked to an incident within 10 minutes"

        incident_ids = _in_container(files, READ_INCIDENT_IDS).split()
        families = [family.family_id for family in load_builtin_families()]
        terms = " OR ".join(f'"{token}"' for token in [*incident_ids, *families, "twin", "scenario"])
        rows = search.export(f"search index=* ({terms}) | stats count", 0, "+1d")
        assert int(rows[0]["count"]) == 0, f"answer-key tokens leaked into Splunk: {rows}"
    finally:
        subprocess.run(["docker", "compose", *files, "stop", "sim"], cwd=REPO, capture_output=True, timeout=300)
