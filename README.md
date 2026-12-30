# SIEM simulator for cybersecurity training

A personal training range for security analysts. A fictional managed IT provider, Ridgeline Managed IT, looks after
four clients — a law firm, a manufacturer, a dental practice and a non-profit. Their computers, firewalls and
Microsoft 365 tenants stream realistic logs into your own Splunk, day and night: Windows security events, Sysmon,
FortiGate firewall logs, Entra ID sign-ins and Microsoft 365 audit records. Everything is fictional.

Woven through that normal traffic are intrusions — phishing that lands on an endpoint, an exposed service brute-forced
from the internet, a Microsoft 365 account takeover — each with a benign lookalike that trips the same rules without
being an attack. You work shifts in a built-in console: triage the alerts, open a case, record scope and ATT&CK
techniques, reach a verdict, and get a graded debrief that shows what you caught and what you missed.

## What you need

- Windows 10 or 11 with [Docker Desktop](https://www.docker.com/products/docker-desktop/) using WSL 2, on an Intel or
  AMD processor (the Splunk image has no ARM build). macOS and Linux on x86-64 work too.
- 16 GB of memory.
- About 25 GB of free disk: the Splunk image, plus up to 20 GB of stored logs (adjustable — see Settings).

## Start

**Windows, the quick way:** double-click `start.bat`. It checks Docker, builds and starts the stack, waits for the
console, and opens it in your browser. Run `scripts\Install-Desktop-Shortcut.ps1` once (right-click → *Run with
PowerShell*) to put a **SIEM Simulator** icon on your Desktop and Start menu, then launch it from there like any
app; `stop.bat` stops it. Both need [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and
running.

**Any platform, by hand:** open a terminal in this folder and run:

```
docker compose up -d
```

Then open the training console at <http://localhost:8080> and Splunk at <http://localhost:8000>. Splunk Free has no
user accounts: it signs you in as `admin` by itself.

The first start downloads about 2.3 GB, and Splunk takes a few minutes to come up. The console shows a "Splunk is
starting" banner until it is ready; then the generator backfills the last 24 hours and streams live. Go to the
**Shift** page, start a shift, and work the alerts it raises.

To follow the logs:

```
docker compose logs -f sim
```

### Credentials

The compose file ships with throwaway defaults for local-only use (both Splunk and the console are published on
`127.0.0.1`, never to your network). To set your own, create a `.env` file next to `docker-compose.yml`:

```
SPLUNK_PASSWORD=change-me-to-something-long
SIEMSIM_HEC_TOKEN=paste-a-uuid-here
```

Never put passwords or tokens in `settings.toml` — it is mounted read-only in the container and easy to commit by
mistake.

## Memory for WSL

Splunk plus the generator want roughly 6–8 GB. If Docker Desktop is slow or the Splunk container keeps restarting,
cap WSL's memory so Windows keeps enough for itself. Create `C:\Users\<you>\.wslconfig` with:

```
[wsl2]
memory=10GB
```

Then run `wsl --shutdown` in PowerShell and start Docker Desktop again.

## Settings

Edit `settings.toml` and restart with `docker compose restart sim`:

- `[world] seed` — `0` picks a random world on first start and keeps it; any other number fixes a repeatable world.
- `[world] timezone` — an [IANA zone](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones) such as
  `"America/Chicago"`. The world's people keep working hours in it and the console renders times in it. Left empty,
  the world runs on UTC and the console offers to set Splunk Web to your browser's zone.
- `[budget] daily_mb` — data sent to Splunk per day (at most 450; Splunk Free allows 500).
- `[shift]` — the length and difficulty tier the Shift page offers by default.
- `[storage] splunk_max_gb` — disk Splunk may use across its four indexes (5–500 GB). The oldest data goes first.

## Start over

To wipe everything and generate a brand-new world:

```
docker compose down -v
docker compose up -d
```

To wipe only Splunk's indexed logs but keep the world and your cases:

```
docker compose down
docker volume rm siemsim_splunk-var
docker compose up -d
```

## Stay out of `src/siemsim/scenarios/`

That folder is the answer key. Each attack family there spells out exactly what its intrusion does, which accounts
and hosts it touches, and how its benign twin differs. Reading it spoils the training the way reading the solution
spoils a puzzle. Everything you need to solve a shift is in the logs and the console; the graded debrief reveals the
rest once you have closed the case.

## Writing your own detection rules

Detections live in `detections/*.toml`, one rule per file, and the console runs them on a schedule against Splunk.
Add a file and it is picked up on the next run; watch it and its latest results on the **Detections** page. A rule
looks like this:

```toml
id = "office_child_shell"
name = "Office app started a shell or script host"
severity = "high"                 # info | low | medium | high | critical
schedule_minutes = 5              # how often to run
lookback_minutes = 10            # how far back each run searches
mitre = ["T1566.001", "T1204.002"]
description = "Word or Excel spawning a shell — the usual sign of a malicious macro."
entity_fields = ["user", "dest"] # the fields that make one alert
spl = '''
index=sysmon EventCode=1 parent_process_name IN ("WINWORD.EXE", "EXCEL.EXE")
| stats count, min(_time) AS first_seen, max(_time) AS last_seen by client, user, dest
'''
```

The search must return `client` and each of the `entity_fields`, plus `first_seen` and `last_seen`. Repeat hits on
the same entities fold into one alert whose count grows.

## Roadmap

This is phase 1: a living world, three attack families each with a benign twin, and the console — alerts, cases,
graded debriefs, Intel lookups and shifts.

- **Phase 2** — response actions you take in the console (isolate a host, disable an account), with grading that
  rewards the right response and penalizes the needless one; more attack families; and a coach that hints when you
  stall.
- **Phase 3** — campaigns that span several shifts, an analytics view of your progress over time, and a way to share
  and import custom scenarios.

## For developers

Tests run without Splunk:

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

End-to-end tests need a running Splunk with HEC and the REST API published on `127.0.0.1` (the test overlay does
this), and these environment variables: `SIEMSIM_E2E_HEC=http://127.0.0.1:8088`,
`SIEMSIM_E2E_API=http://127.0.0.1:8089`, `SIEMSIM_E2E_TOKEN` and `SIEMSIM_E2E_PASSWORD` (the credentials above).

```
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
.venv/bin/pytest -m splunk
```

After editing the field definitions in `splunk/apps/siemsim/`, `docker compose restart splunk` loads them.

## Attribution

Splunk's `iplocation` command, and the simulator's choice of addresses, use the DB-IP City Lite database that ships
with Splunk: IP Geolocation by [DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). `tools/build_address_pools.py` picks the simulator's
address blocks so that every address locates where the world says it is.

---

Everything here is fictional. The people, companies, domains and addresses do not refer to anyone real.
