# SIEM simulator for cybersecurity training

A personal training range for security analysts. A fictional managed IT provider, Ridgeline Managed IT, looks after
four clients. Their computers, firewalls and Microsoft 365 tenants stream realistic logs into your own Splunk, day and
night: Windows security events, Sysmon, FortiGate firewall logs, Entra ID sign-ins and Microsoft 365 audit records.
Everything is fictional.

This first version streams logs only, so you can start practising searches. The console (alerts, cases and graded
debriefs) comes next.

## What you need

- Windows 10 or 11 with [Docker Desktop](https://www.docker.com/products/docker-desktop/) using WSL 2, on an Intel or
  AMD processor (the Splunk image has no ARM version)
- 16 GB of memory
- About 25 GB of free disk: the Splunk image, plus up to 20 GB of stored logs (adjustable, see Settings)

## Start

First, set your time zone. Open `settings.toml` and put your zone after `timezone =` under `[world]`, for example
`timezone = "America/Chicago"` or `timezone = "Europe/London"` (the names are in the
[time zone list](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones)). The world's people keep working
hours in that zone, and Splunk shows times in it. Left empty, the world runs on UTC.

Then open a terminal in this folder and run:

```
docker compose up -d
```

Then open Splunk at <http://localhost:8000>. Splunk Free has no user accounts: it signs you in as `admin` by itself.

The first start downloads about 2.3 GB, and Splunk takes a few minutes to start. The generator waits for it, fills
in the last 24 hours, then streams live. To watch it:

```
docker compose logs -f sim
```

To check that the generator can reach Splunk:

```
docker compose run --rm sim siemsim check-splunk
```

`docker compose stop` stops everything and keeps your data. After a pause (the PC slept, Docker stopped), the generator
fills in up to the last 24 hours when it starts again. `docker compose down -v` deletes everything, including Splunk's
data and the world (a new start builds a new one).

## Memory for WSL

Docker Desktop runs in a WSL 2 virtual machine. Splunk needs about 4 GB of it. If Docker or Splunk feels slow, give
the virtual machine more memory: create `%UserProfile%\.wslconfig` with

```
[wsl2]
memory=8GB
```

then run `wsl --shutdown` in a terminal and start Docker Desktop again.

## Credentials

Everything listens on `127.0.0.1` only, so nothing is reachable from other computers. The defaults are:

| What | Default | Change with |
|------|---------|-------------|
| Splunk's `admin` password (used by the simulator's REST calls) | `siemsim-local-only` | `SPLUNK_PASSWORD` |
| HTTP Event Collector (HEC) token | `6d3c1f0a-4b7e-4f2a-9c51-8e2d7a90b6f4` | `SIEMSIM_HEC_TOKEN` |

To change them, create a file named `.env` next to `docker-compose.yml` before the first start:

```
SPLUNK_PASSWORD=choose-a-password
SIEMSIM_HEC_TOKEN=choose-a-guid
```

`.env` is never committed. Splunk keeps the password it was first started with; to change it later, delete Splunk's
data with `docker compose down -v` first. Credentials never go in `settings.toml`.

## How the simulator reaches Splunk

Both containers share Docker's private network. The simulator sends events to HEC at `http://splunk:8088` and uses
Splunk's REST API at `http://splunk:8089` (to set index sizes now, and to run detections later). Neither port is
published to Windows, so splunkd's own TLS is switched off inside that network (`SPLUNKD_SSL_ENABLE=false`).

Splunk Free refuses REST sign-ins that don't come from inside its own container. The bundled app sets
`allowRemoteLogin = always` (`splunk/apps/siemsim/default/server.conf`) so the simulator's container can sign in.
Splunk Web on `localhost:8000` already gives anyone on the PC full admin rights, so this opens nothing new.

All field definitions ship in that app (`splunk/apps/siemsim/`): no Splunk account and no Splunkbase add-ons. Splunk
copies the app in on every start, keeping anything you change through Splunk itself.

## Settings

`settings.toml` holds what you can change. Restart the generator after editing it: `docker compose restart sim`.
If a value is out of range, the generator won't start, and its log (`docker compose logs sim`) names the setting.

| Setting | Default | Meaning |
|---------|---------|---------|
| `budget.daily_mb` | 400 | Data sent to Splunk a day, in MB, backfill included. At most 450: Splunk Free indexes 500 MB a day, and three days over that in 30 days switch search off. |
| `storage.splunk_max_gb` | 20 | Disk the four indexes may use, 5 to 500 GB. When an index is full, Splunk deletes its oldest data. |
| `world.seed` | 0 | 0 picks a random world at the first start and keeps it. Any other number fixes the world. |
| `world.timezone` | empty | The world's time zone: people keep working hours in it, and Splunk shows times in it. Empty means UTC. Best set before the first start: a change moves the working day from then on, not the history already in Splunk. |
| `shift.*` | 90 minutes, tier 1 | Used by the console's shifts, coming later. |

## The data

| Index | What | Sourcetypes |
|-------|------|-------------|
| `wineventlog` | Windows Security, System and PowerShell logs | `XmlWinEventLog` |
| `sysmon` | Sysmon (process starts, network connections, DNS) | `XmlWinEventLog` |
| `firewall` | FortiGate traffic, VPN and web filter logs | `fortigate_traffic`, `fortigate_event`, `fortigate_utm` |
| `o365` | Entra ID sign-ins and Microsoft 365 audit records | `azure:monitor:aad`, `o365:management:activity` |

Every event carries a `client` field: `dental` (Cedar Hollow Dental, 19 people), `law` (Ashford Kerr LLP, 43),
`nonprofit` (Harvest Bridge Alliance, 31) or `mfg` (Ironvale Manufacturing, about 1,500 people with two domain
controllers and a shop floor).

Things worth knowing about normal activity:

- People keep working hours in the world's time zone. PCs stay awake until a while after their user leaves, and
  servers never sleep, so nights are quiet but never silent.
- Some ordinary activity looks suspicious at first sight. Telling it apart from an attack is part of the training.
- Sysmon follows a community-style configuration (like SwiftOnSecurity's): it logs network connections only for
  programs in user folders, built-in Windows tools and unusual ports, and leaves common noise out of its DNS log. Most
  web browsing shows in the firewall logs, not in Sysmon.

## Starter searches

Set the time picker to "Last 24 hours".

What is arriving:

```
| tstats count where index IN (wineventlog, sysmon, firewall, o365) by index, sourcetype
```

Failed Windows logons, by account and source:

```
index=wineventlog EventCode=4625 | stats count by client, user, src_ip | sort - count
```

Failed cloud sign-ins, with where they came from:

```
index=o365 sourcetype=azure:monitor:aad action=failure | iplocation src_ip | stats count by user, app, Country
```

Who the firewalls blocked, and how many different ports each source tried:

```
index=firewall sourcetype=fortigate_traffic action=blocked | stats count, dc(dest_port) AS ports by client, src | sort - count
```

The programs that start most often, and the rarest ones:

```
index=sysmon EventCode=1 | stats count by Image | sort - count
```

```
index=sysmon EventCode=1 | rare limit=20 Image
```

## For developers

Tests run without Splunk:

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

End-to-end tests need a running Splunk with HEC and the REST API published on `127.0.0.1` (the test overlay does
this), and these environment variables: `SIEMSIM_E2E_HEC=http://127.0.0.1:8088`, `SIEMSIM_E2E_API=http://127.0.0.1:8089`,
`SIEMSIM_E2E_TOKEN` and `SIEMSIM_E2E_PASSWORD` (the credentials above).

```
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
.venv/bin/pytest -m splunk
```

The Compose test (`tests/e2e/test_compose_logs.py`) rebuilds and starts the generator as on a new PC: it forgets where
the generator got to, so the generator backfills the last 24 hours again within what is left of the day's budget. It
stops the generator when it's done. If your machine needs extra Compose files to build the image (for a proxy's
certificate, say), list all the files in `SIEMSIM_E2E_COMPOSE`, for example
`SIEMSIM_E2E_COMPOSE="-f docker-compose.yml -f docker-compose.dev.yml -f my-build.yml"`.

After editing the field definitions in `splunk/apps/siemsim/`, `docker compose restart splunk` loads them. Faster,
without a restart:

```
docker exec siemsim-splunk-1 sudo bash -c 'cp -r /opt/siemsim-src/apps/siemsim/. /opt/splunk/etc/apps/siemsim/ && chown -R splunk:splunk /opt/splunk/etc/apps/siemsim'
```

then POST to `/services/apps/local/siemsim/_reload` on the REST API and run `| makeresults | extract reload=true` once
in Splunk.

## Attribution

Splunk's `iplocation` command, and the simulator's choice of addresses, use the DB-IP City Lite database that ships
with Splunk: IP Geolocation by [DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). `tools/build_address_pools.py` picks the simulator's
address blocks so that every address locates where the world says it is.
