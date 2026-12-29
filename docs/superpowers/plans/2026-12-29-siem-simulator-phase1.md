# SIEM Simulator, Phase 1 (Core Loop): Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working training range on the user's Windows PC. A persistent fictional MSP world streams realistic logs into real Splunk (Free license). Shifts hide randomized attacks and lookalikes in the noise, and a local console provides the alert queue, cases, Intel lookups, detections and graded debriefs.

**Architecture:** Two containers started by one `docker compose up -d`: `splunk` (`splunk/splunk:10.9.0`, Free license, plus our bundled Splunk app) and `sim`. The `sim` container is one Python process that runs three loops: the generator (baseline activity and incident stages → HEC), the detection runner (SPL rules over Splunk's REST search API → alerts), and the FastAPI console. State lives in SQLite in a named volume. Ground truth never enters Splunk.

**Tech Stack:** Python ≥ 3.12, FastAPI + Jinja2 + htmx (vendored, no JS build), httpx, SQLite (stdlib `sqlite3`), `tomllib`, pytest. Splunk 10.9 in Docker.

**Spec:** `docs/superpowers/specs/2026-12-29-siem-simulator-design.md`

**Scope:** Phase 1 only (spec §8, item 1). Phases 2 and 3 get their own plans once this one ships. Work on branch `phase-1-core-loop`.

**Build workspace:** the Docker daemon runs here (`dockerd`, already verified). E2E tests need Splunk up first: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d splunk`. They are marked `splunk`, excluded by default, and run with `pytest -m splunk`. Two more markers are also excluded by default:
- `slow`: long offline checks.
- `calibration`: sends about 250 MB to Splunk. The Free license allows 500 MB a day, so run it at most once a day per Splunk instance, or reset Splunk first with `docker compose down -v`.

Image builds here go through the workspace's HTTPS proxy. Pass the proxy and its CA bundle to `docker build` as a build argument and a build secret, never by turning off TLS verification. The Dockerfile must still build unchanged on the user's PC.

## Global Constraints

- Splunk image `splunk/splunk:10.9.0` (Intel/AMD only), with env `SPLUNK_START_ARGS=--accept-license`, `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com` and `SPLUNK_LICENSE_URI=Free`.
- Free license: at most 500 MB/day. Three license warnings in a rolling 30 days disables search.
- Data budget: the generator aims for ≤ 400 MB/day, counted as 400,000,000 bytes of `_raw`. This is a hard budget that also counts backfill, and settings may never raise it above 450.
- Backfill covers at most 24 hours and uses at most 50% of the day's remaining budget.
- Splunk Web is at `http://localhost:8000` and the console at `http://localhost:8080`. Both are published on `127.0.0.1` only.
- No Splunk account and no Splunkbase add-ons. All field definitions ship in `splunk/apps/siemsim/`.
- Everything is fictional. Attacker addresses and ordinary unknown external addresses come from one pool (`siemsim.world.addresses.external_ip`). Reputation lookups go only to the built-in Intel page.
- The answer key (scenario content, its briefs and its tests) lives only under `src/siemsim/scenarios/`. Ground truth is never written into Splunk data. This plan and commit messages describe scenario work at the family level only.
- Events carry the real current time. The world's time zone drives working hours and is the zone both Splunk and the console display.
- Windows PC target (Docker Desktop, WSL 2): Splunk data lives in named volumes, and line endings are LF everywhere (`.gitattributes`).
- Shifts are 60, 90 or 120 minutes, in tiers 1 and 2 only (tier 3 is phase 3), at roughly 4 to 6 alerts an hour.
- Phase-1 families must not depend on approvals or response actions.
- Splunk's stored data is capped: default 20 GB, adjustable in the settings file.
- Grading avoids multiple choice where possible: scope (users and hosts) is typed free text.
- The console has five tabs in phase 1: Alerts, Cases, Intel, Detections, Shift. Approvals arrive in phase 2.

## Review Focus

1. **Splunk still starting.** Its first start on Windows takes minutes. Expected: the generator waits and backfills once Splunk is ready, and the console shows "Splunk is starting" instead of errors. Tests: Task 11 `test_startup_waits_for_hec_then_backfills`, Task 19 `test_alerts_page_shows_splunk_starting_banner`.
2. **The PC sleeps, or Docker pauses, mid-shift.** Expected: the shift clock pauses, pending stages and the shift end move later by the gap, and no burst of stale incident events arrives. Tests: Task 11 `test_tick_after_gap_calls_on_gap`, Task 13 `test_gap_moves_pending_stages_and_shift_end`.
3. **Several restarts in one day.** Expected: the day's total, repeated backfills included, stays within budget, and incident events still flow when the baseline budget is spent. Tests: Task 10 `test_three_backfills_in_one_day_stay_within_budget`, `test_essential_groups_pass_when_budget_exhausted`.
4. **Scope typed in different forms** (`IRONVALE\jdoe`, a UPN, mixed case, an FQDN, an internal IP). Expected: all of these are graded as the same entity. Tests: Task 14 `test_normalize_user_accepts_common_forms`, `test_normalize_host_accepts_fqdn_ip_and_case`.
5. **A user-edited detection rule that's broken or returns thousands of rows.** Expected: the error shows on the Detections page, other rules keep running, and alerts are capped at 200 rows per run. Tests: Task 14 `test_broken_rule_is_recorded_and_others_run`, `test_rows_capped_at_200`, Task 19 `test_detections_page_shows_rule_error`.

---

## File Structure

```
siem-simulator/
  pyproject.toml  settings.toml  docker-compose.yml  docker-compose.dev.yml  Dockerfile
  README.md  .gitattributes  .gitignore
  detections/*.toml                      # detection rules (user-readable, mounted read-write)
  splunk/apps/siemsim/default/{app,indexes,props,transforms,fields,authorize}.conf
  splunk/apps/siemsim/metadata/default.meta
  src/siemsim/
    cli.py  settings.py  db.py  timeutil.py
    world/        model.py build.py addresses.py data/{first_names,last_names}.txt data/clients.toml
    formats/      event.py records.py winxml.py fortigate.py entra.py o365.py validate.py schemas.py
    actions/      context.py logon.py process.py admin.py network.py cloud.py
    activity/     rhythm.py people.py it_ops.py lookalikes.py engine.py
    generator/    hec.py budget.py loop.py
    engine/       family.py spl.py attack.py registry.py scheduler.py runner.py contract.py
    scenarios/    ANSWER KEY: identity_m365/ exposed_service/ phish_endpoint/ tests/
    splunk/       search.py admin.py
    detections/   rules.py runner.py
    grading/      normalize.py matching.py attack_ids.py grade.py data/attack_techniques.csv
    intel/        store.py
    console/      app.py routes/{alerts,cases,intel,detections,shift}.py templates/ static/
  tests/          mirrors src/siemsim/ (minus scenarios), plus tests/e2e/
  conftest.py     shared fixtures at the repo root, so src/siemsim/scenarios/tests/ sees them too
```

Shared test fixtures, defined in the repo-root `conftest.py` in Task 2 and extended later:
- `world` = `build_world(1234, date(2026, 12, 1))`
- `tz` = `ZoneInfo("America/Chicago")`
- `T` = `datetime(2026, 12, 9, 16, 30, tzinfo=UTC)` (Wednesday 10:30 in Chicago)
- `ctx` (Task 6)
- `store` (Task 10)

---

### Task 1: Project skeleton and the Splunk contract (verify the riskiest thing first)

**Files:**
- Create: `pyproject.toml`, `.gitattributes` (`* text=auto eol=lf`), `.gitignore`, `docker-compose.yml` (splunk service only for now), `docker-compose.dev.yml` (publishes `127.0.0.1:8088` and `127.0.0.1:8089`), `splunk/apps/siemsim/default/app.conf`, `splunk/apps/siemsim/default/indexes.conf`, `splunk/apps/siemsim/default/authorize.conf`, `splunk/apps/siemsim/default/fields.conf`, `splunk/apps/siemsim/metadata/default.meta`, `src/siemsim/__init__.py`, `src/siemsim/formats/event.py`, `src/siemsim/generator/hec.py`, `src/siemsim/splunk/search.py`
- Test: `tests/generator/test_hec.py`, `tests/splunk/test_search.py`, `tests/e2e/conftest.py`, `tests/e2e/test_splunk_contract.py`

**Interfaces:**
- Produces:
  - `Event(time: datetime, index: str, sourcetype: str, source: str, host: str, client: str, raw: str)` (frozen; `time` is tz-aware UTC)
  - `EventGroup(events: tuple[Event, ...], essential: bool = False)`
  - `raw_bytes(groups: Iterable[EventGroup]) -> int` (UTF-8 length of `raw`)
  - index constants `IDX_WIN="wineventlog"`, `IDX_SYSMON="sysmon"`, `IDX_FW="firewall"`, `IDX_CLOUD="o365"`
  - `EventSink` protocol (in `generator/hec.py`): `wait_ready(timeout_s: float) -> bool`, `send(events: Sequence[Event]) -> int`
  - `HecClient(url: str, token: str, *, batch_max_events=500, batch_max_bytes=900_000, timeout=10.0, transport=None)` implements `EventSink`; `HecError`
  - `SplunkSearch(base_url: str, username: str, password: str, *, timeout=60.0, transport=None)` with `wait_ready(timeout_s) -> bool`, `export(spl: str, earliest: str | float, latest: str | float, max_rows: int = 200) -> list[dict[str, str]]` and `get(path: str) -> dict`; `SplunkSearchError`
  - `search_link(web_base: str, spl: str, earliest: float, latest: float) -> str`

Config decisions:
- pytest config in `pyproject.toml`:
  - `testpaths = ["tests", "src/siemsim/scenarios/tests"]`, `pythonpath = ["."]`
  - markers `splunk`, `slow` and `calibration`, with `addopts = "-m 'not splunk and not slow and not calibration'"`
  - test folders are packages (they have `__init__.py`)
- `indexes.conf` defines `wineventlog` (maxTotalDataSizeMB 9216), `sysmon` (5120), `firewall` (3584) and `o365` (2560). That's the 20 GB default split 45/25/17.5/12.5; Task 11b makes the total adjustable. Each sets `frozenTimePeriodInSecs = 7776000`.
- `authorize.conf` sets `[role_admin] srchIndexesDefault = main;wineventlog;sysmon;firewall;o365`.
- `fields.conf` sets `[client] INDEXED = true`.
- In compose:
  - Splunk Web is published as `127.0.0.1:8000:8000`.
  - Credentials:
    - `SPLUNK_PASSWORD` and the HEC token come from `${VAR:-default}`, with the defaults written in the README and overridable in a gitignored `.env`.
    - That's acceptable because every port is bound to 127.0.0.1 and Splunk Free has no login anyway.
    - `settings.toml` never holds them; the `sim` container gets them as env vars `SPLUNK_PASSWORD` and `SIEMSIM_HEC_TOKEN`.
  - HEC token: a fixed GUID in `SPLUNK_HEC_TOKEN`, plus `SPLUNK_HEC_SSL=false`.
  - splunkd SSL: try `SPLUNKD_SSL_ENABLE=false`. If the image ignores it, use HTTPS on 8089 and verify against Splunk's own CA, by mounting the `splunk-etc` volume read-only into `sim` and pointing httpx at `auth/cacert.pem`. Never turn verification off.
  - The app is bind-mounted at `/opt/splunk/etc/apps/siemsim`. If the image's provisioning rejects a read-only bind mount, install it with `SPLUNK_APPS_URL` from a tarball instead, and note that in the README.
- HEC payload: one JSON object per event, concatenated, posted to `/services/collector/event` with header `Authorization: Splunk <token>`. Each object is `{"time": <epoch, 3 decimals>, "host", "source", "sourcetype", "index", "event": raw, "fields": {"client": client}}`.

- [ ] **Step 1: Write the failing unit tests**

```python
# tests/generator/test_hec.py   (httpx.MockTransport records requests)
def test_send_posts_batched_json_with_client_field(): ...
    # 3 events -> exactly 1 POST to /services/collector/event; auth header "Splunk tok";
    # body splits into 3 JSON objects with keys {time,host,source,sourcetype,index,event,fields};
    # fields == {"client": "mfg"}; time has 3 decimals; return value == sum of UTF-8 raw lengths
def test_send_splits_batches_by_size(): ...      # batch_max_bytes=300 with three 200-byte raws -> 3 POSTs
def test_send_retries_then_raises(): ...         # always 503 -> HecError after exactly 3 attempts
def test_wait_ready_polls_health(): ...          # /services/collector/health: 503, 503, 200 -> True

# tests/splunk/test_search.py
def test_export_parses_json_lines_results(): ... # lines {"preview":false,"result":{...}} -> list of result dicts
def test_export_prefixes_search_keyword(): ...   # "index=x" sent as "search index=x"; "| tstats ..." sent unchanged
def test_export_raises_with_splunk_message_on_error(): ...  # HTTP 400 with messages[0].text -> SplunkSearchError(text)
def test_export_caps_rows(): ...                 # 500 results streamed -> 200 returned
def test_search_link_encodes_query():
    assert search_link("http://localhost:8000", "index=x | stats count", 1.0, 2.0) == (
        "http://localhost:8000/en-US/app/search/search"
        "?q=search%20index%3Dx%20%7C%20stats%20count&earliest=1.000&latest=2.000")
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pip install -e ".[dev]" && pytest tests/generator/test_hec.py tests/splunk/test_search.py -v`
Expected: FAIL with `ModuleNotFoundError: siemsim.generator.hec`

- [ ] **Step 3: Implement `event.py`, `HecClient` and `SplunkSearch`**

`export` POSTs to `/services/search/v2/jobs/export` with `output_mode=json`, uses basic auth, and stops reading after `max_rows`. `search_link` quotes `q` with `urllib.parse.quote(..., safe="")`.

- [ ] **Step 4: Run the unit tests to verify they pass**

Run: `pytest tests/generator/test_hec.py tests/splunk/test_search.py -v`
Expected: PASS

- [ ] **Step 5: Write the failing e2e contract tests**

```python
# tests/e2e/conftest.py: fixtures `hec` and `search` built from env SIEMSIM_E2E_HEC, SIEMSIM_E2E_API,
#   SIEMSIM_E2E_TOKEN, SIEMSIM_E2E_PASSWORD; skip the module when unset. Helper
#   wait_count(search, spl, expected, timeout_s=90) polls `<spl> | stats count`.
@pytest.mark.splunk
def test_free_license_is_active(search):         # get("/services/licenser/groups"): the active group is "Free"
@pytest.mark.splunk
def test_hec_event_is_searchable(hec, search):   # raw contains a fresh uuid4 -> index=wineventlog "<uuid>" count == 1
@pytest.mark.splunk
def test_client_indexed_field(hec, search):      # client::mfg "<uuid>" count == 1
@pytest.mark.splunk
def test_default_indexes_cover_sim_indexes(hec, search):  # "<uuid>" with no index= finds it
```

- [ ] **Step 6: Start Splunk and run the e2e tests**

Run: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d splunk`, wait for it to be healthy, then `pytest -m splunk tests/e2e/test_splunk_contract.py -v`
Expected: PASS.

If HEC is refused under Free, add a `FileSink(directory)` implementing `EventSink`, which writes raw events to per-sourcetype files that a monitor stanza in the app reads, and re-run. If the REST search API is unusable under Free, **stop and report to the user** before going further. The fallbacks (trial license, developer license, or detections in Python) change the design.

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "Add project skeleton, HEC client, Splunk search client and Splunk contract tests"
```

### Task 2: The world

**Files:**
- Create: `src/siemsim/world/{__init__,model,build,addresses}.py`, `src/siemsim/world/data/{first_names.txt,last_names.txt,clients.toml}`
- Test: `conftest.py` (repo root), `tests/world/test_build.py`, `tests/world/test_addresses.py`

**Interfaces:**
- Produces (all frozen dataclasses):
  - `Person`:
    - `id: str` (e.g. `"mfg-0042"`), `client: str`, `first: str`, `last: str`
    - `sam: str` (AD logon name, or local name for cloud-only clients), `upn: str`, `display_name: str`
    - `department: str`, `role: str` (`staff|manager|it_admin|executive|volunteer|msp_tech|service`)
    - `workstation: str | None`, `start_hour: float`, `end_hour: float`
    - `home_country: str` (alpha-2), `home_ip: str`
    - `hired: date | None` (None: employed before the world began), `leaves: date | None`
  - `Host`:
    - `name: str`, `client: str`, `kind: str` (`workstation|server|dc`), `os: str`
    - `ip: str`, `fqdn: str`, `roles: tuple[str, ...]`, `logs_endpoint: bool`, `primary_user: str | None`
  - `Client`:
    - `key: str`, `name: str`, `prefix: str`, `domain: str`, `ad_domain: str | None`, `ad_fqdn: str | None`
    - `tenant_id: str`, `subnet: str`, `egress_ip: str`, `firewall: str`
    - `people: tuple[Person, ...]`, `hosts: tuple[Host, ...]`
  - `World`:
    - fields: `seed: int`, `msp: Client`, `clients: tuple[Client, ...]`, `geo: Mapping[str, tuple[str, str]]` (IP → country alpha-2 and city)
    - methods: `client(key)`, `person(id)`, `host(name)`, `host_by_ip(ip) -> Host | None`, `all_people()`, `all_hosts()`
  - `build_world(seed: int, epoch: date) -> World` (`epoch` is the date of the first start)
  - `external_ip(rng: Random) -> str`, `is_excluded(ip: str) -> bool`, `WELL_KNOWN: dict[str, tuple[str, ...]]` (service name → real destination IPs, e.g. `"google_dns": ("8.8.8.8",)`)

Values pinned from the spec, plus my calls marked:
- `CLIENT_SIZES = {"dental": 15, "law": 40, "nonprofit": 25, "mfg": 1500}`
- `MSP_TECHS = 6`
- `MFG_ENDPOINT_LOGGING_SHARE = 0.25`
- Prefixes `DEN-`, `LAW-`, `NPO-`, `MFG-`. The MSP's key is `msp`, with prefix `RMIT-` and no hosts.
- Names and domains in `clients.toml`:

  | Key | Name | Domain | AD |
  |---|---|---|---|
  | `msp` | Ridgeline Managed IT | `ridgelinemit.com` | none |
  | `dental` | Cedar Hollow Dental | `cedarhollowdental.com` | none |
  | `law` | Ashford Kerr LLP | `ashfordkerr.com` | none |
  | `nonprofit` | Harvest Bridge Alliance | `harvestbridge.org` | none |
  | `mfg` | Ironvale Manufacturing | `ironvale.com` | `IRONVALE` / `corp.ironvale.com` |

- Hosts:
  - mfg: ≥ 2 DCs (`MFG-DC01`, `MFG-DC02`), file servers `MFG-FS01` and `MFG-FS02`, `MFG-APP01`, `MFG-SQL01`, and a vulnerability scanner `MFG-SCAN01`.
  - law: `LAW-SRV01`.
  - One law host and one mfg host carry role `internet_exposed`.
- Logging: every server and DC sets `logs_endpoint=True`. Small clients log every workstation.
- Countries are ISO alpha-2 codes everywhere in the world model and in plans. Only the FortiGate renderer turns them into names.
- Hires and leavers, spread over the 365 days after `epoch`:
  - mfg: about 2 hires and 2 leavers a month
  - each small client: about 1 of each a quarter
  - accounts exist only from `hired` and until `leaves`
- Addresses: `external_ip` excludes all special-purpose ranges (RFC 6890 set, CGNAT, documentation, benchmarking, multicast/reserved) plus the blocks used for `WELL_KNOWN` destinations.

- [ ] **Step 1: Write the failing tests**

```python
def test_world_is_deterministic(): assert build_world(7, E) == build_world(7, E) != build_world(8, E)   # E = date(2026, 12, 1)
def test_client_sizes_match_spec(world):         # staff (role not in {service, msp_tech}) employed on epoch, per client
                                                 # == CLIENT_SIZES; msp techs == 6
def test_hires_and_leavers_after_epoch(world):   # mfg: 18-30 hires and 18-30 leavers, all within 365 days after epoch
def test_names_unique(world):                    # sam and upn unique within each client; host names unique world-wide
def test_hostname_prefixes(world):               # every host of a client starts with client.prefix
def test_mfg_has_ad_and_servers(world):          # ad_domain == "IRONVALE"; >= 2 hosts kind "dc"; a host with role "file"
def test_cloud_only_clients_have_no_ad(world):   # dental, law, nonprofit: ad_domain is None
def test_mfg_endpoint_logging_share(world):      # 0.22 <= logging mfg workstations / all mfg workstations <= 0.28
def test_servers_and_small_clients_all_log(world)
def test_internet_exposed_hosts(world):          # exactly one law host and one mfg host have role "internet_exposed"
def test_internal_ips_inside_client_subnet(world)
def test_world_external_ips_public_and_geolocated(world):  # home_ip / egress_ip: is_global, not is_excluded, in world.geo
def test_external_ip_never_excluded():           # 10_000 draws with Random(1): all is_global and not is_excluded
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/world -v`
Expected: FAIL with `ModuleNotFoundError: siemsim.world`

- [ ] **Step 3: Implement the model, builder, address pool and data files**

Everything derives from `Random(f"world:{seed}")`. Home countries are weighted ≥ 95% `US`. Working hours follow role (shop floor earlier, legal later).

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/world -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add deterministic MSP world with four clients"
```

### Task 3: Windows event rendering (Security, Sysmon, PowerShell) and validation

**Files:**
- Create: `src/siemsim/formats/{records,winxml,schemas,validate}.py`
- Test: `tests/formats/test_winxml.py`, `tests/formats/test_records.py`

**Interfaces:**
- Consumes: `Event`, `Host`
- Produces:
  - `RecordCounter`: `next(host: str, channel: str) -> int`, `to_dict() -> dict[str, int]`, `RecordCounter.from_dict(d)`
  - `render_security(time: datetime, host: Host, event_id: int, record_id: int, data: Mapping[str, str]) -> Event`
  - `render_sysmon(time, host, event_id: int, record_id: int, data: Mapping[str, str]) -> Event`
  - `render_powershell(time, host, record_id: int, script_text: str, script_block_id: str, message_number: int = 1, message_total: int = 1, path: str = "") -> Event`
  - `validate(event: Event) -> list[str]` (empty means valid; dispatches on source and sourcetype)
  - `parse_fields(event: Event) -> dict[str, str]`:
    - XML: `EventID`, `Computer`, `Channel`, `EventRecordID`, `Provider`, `SystemTime`, plus every `<Data Name=...>`
    - FortiGate: its key=value pairs, unquoted
    - JSON: flattened with dots

Pinned:
- Sources:
  - Security: index `wineventlog`, sourcetype `XmlWinEventLog`, source `XmlWinEventLog:Security`
  - Sysmon: index `sysmon`, source `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
  - PowerShell: index `wineventlog`, source `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational`
  - `Event.host` is the short host name. `<Computer>` holds the FQDN.
  - `SystemTime` is UTC with 7 fractional digits and a `Z` suffix.
- Supported event IDs (anything else fails validation):
  - Security `{4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4720, 4722, 4724, 4725, 4728, 4732, 4740, 4756, 4768, 4769, 4771, 4776, 1102}`
  - Sysmon `{1, 3, 10, 11, 13, 22}`
  - PowerShell `{4104}`
- `schemas.py` holds, per event ID: the required `Data` names, the Task/Keywords/Opcode values, and value rules:
  - `LogonType ∈ {2,3,4,5,7,8,9,10,11}`
  - 4625 `Status`/`SubStatus` must be in the documented NTSTATUS set (`0xC000006D`, `0xC000006A`, `0xC0000064`, `0xC0000234`, `0xC0000072`, `0xC000006F`, `0xC0000070`, `0xC0000071`, `0xC0000193`)
  - Take field lists and task codes from Microsoft's event documentation and public samples (spec §9). 1102 uses provider `Microsoft-Windows-Eventlog`.

- [ ] **Step 1: Write the failing tests**

```python
def test_security_4624_valid_and_parses(world, T):  # validate == []; parse_fields: EventID "4624", Computer == host.fqdn,
                                                    # TargetUserName as given; SystemTime ends "Z" with 7 decimals;
                                                    # index/source/sourcetype/host/client as pinned
def test_validate_flags_missing_required_field(world, T)  # 4624 without LogonType -> an error mentioning "LogonType"
def test_validate_flags_bad_logon_type(world, T)          # LogonType "6" -> error
def test_validate_rejects_unsupported_event_id(world, T)  # 4663 -> error
def test_sysmon_1_valid(world, T)                         # provider Microsoft-Windows-Sysmon, Channel ".../Operational"
def test_powershell_4104_valid(world, T)
def test_record_counter_monotonic():  # next("A","Security") -> 1, 2; next("A","Sysmon") -> 1; next("B","Security") -> 1;
                                      # from_dict(to_dict()).next("A","Security") -> 3
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/formats -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement the renderers, schemas, `validate` and `parse_fields`**

Build XML with `xml.sax.saxutils.escape`, in the attribute order real events use. Parse with `xml.etree.ElementTree`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/formats -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Render and validate Windows Security, Sysmon and PowerShell events"
```

### Task 4: Firewall and cloud rendering (FortiGate, Entra ID sign-ins, Microsoft 365 audit)

**Files:**
- Create: `src/siemsim/formats/{fortigate,entra,o365}.py`; extend `schemas.py` and `validate.py`
- Test: `tests/formats/test_fortigate.py`, `tests/formats/test_entra.py`, `tests/formats/test_o365.py`

**Interfaces:**
- Produces:
  - `render_fortigate(time: datetime, client: Client, tz: ZoneInfo, kind: str, fields: Mapping[str, str | int]) -> Event`
    - `kind ∈ {"traffic", "event", "utm"}` maps to sourcetypes `fortigate_traffic`, `fortigate_event`, `fortigate_utm`
    - index `firewall`, source `udp:514`, host `client.firewall`
  - `Signin` dataclass with fields `upn`, `display_name`, `user_id`, `ip`, `country`, `city`, `app`, `client_app`, `error_code: int`, `failure_reason: str`, `mfa_detail: str | None`, `ca_status: str`, `interactive: bool`, `user_agent: str`, `signin_id: str`, `correlation_id: str`
  - `render_signin(time, client: Client, signin: Signin) -> Event`: sourcetype `azure:monitor:aad`, index `o365`, source `azure_eventhub`
  - `render_audit(time, client: Client, operation: str, workload: str, user_id: str, client_ip: str, record_type: int, extra: Mapping[str, Any] | None = None) -> Event`: sourcetype `o365:management:activity`, index `o365`, source `o365_management_activity`

Pinned:
- FortiGate lines start with `date= time= devname= devid= eventtime= tz= logid= type= subtype= level= vd=`. Strings are quoted and integers bare. `tz` is the world zone's offset at that instant (`"-0600"` for Chicago in December).
- Sign-ins use the diagnostic-settings shape: `time`, `category: "SignInLogs"`, `operationName: "Sign-in activity"`, `tenantId`, and `properties` with `id`, `correlationId`, `userPrincipalName`, `userDisplayName`, `userId`, `ipAddress`, `location.{countryOrRegion,city}`, `status.{errorCode,failureReason}`, `appDisplayName`, `clientAppUsed`, `conditionalAccessStatus`, `isInteractive`, `userAgent`, `authenticationDetails`.
- Audit records carry `CreationTime`, `Id`, `Operation`, `OrganizationId`, `RecordType`, `ResultStatus`, `UserKey`, `UserType`, `Workload`, `ClientIP` and `UserId`.
- Supported operations: `UserLoggedIn`, `UserLoginFailed`, `FileAccessed`, `FileModified`, `FileDownloaded`, `FileUploaded`, `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox`, `MailItemsAccessed`, `Send`, `Add member to role.`, `Add user.`, `Disable account.`, `Reset user password.`
- FortiGate country fields (`srccountry`, `dstcountry`) hold country names, mapped from alpha-2 codes by `COUNTRY_NAMES` in `formats/fortigate.py`.

- [ ] **Step 1: Write the failing tests**

```python
def test_traffic_line_valid(world, tz, T)       # parse_fields has all required traffic keys; strings quoted, ints bare;
                                                # sourcetype fortigate_traffic; host == client.firewall; validate == []
def test_traffic_tz_offset(world, tz, T)        # fields["tz"] == "-0600"
def test_vpn_failure_requires_user_and_remip(world, tz, T)  # kind "event", subtype "vpn", action "ssl-login-fail" without user -> error
def test_signin_shape(world, T)                 # category "SignInLogs"; tenantId == client.tenant_id; required properties
                                                # present; sourcetype azure:monitor:aad; validate == []
def test_failed_signin_has_failure_reason(world, T)  # error_code 50126 with failure_reason "" -> validation error
def test_audit_new_inbox_rule_shape(world, T)   # required keys; Id is a GUID; Operation "New-InboxRule"; validate == []
def test_audit_rejects_unknown_operation(world, T)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/formats -v`
Expected: the new tests FAIL

- [ ] **Step 3: Implement the three renderers and extend the schemas**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/formats -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Render and validate FortiGate, Entra ID and Microsoft 365 audit events"
```

### Task 5: Bundled Splunk app field extractions (the shape rule)

**Files:**
- Create: `splunk/apps/siemsim/default/{props,transforms}.conf`
- Test: `tests/e2e/test_field_extraction.py`

**Interfaces:**
- Consumes: every renderer from Tasks 3–4, plus `HecClient` and `SplunkSearch`
- Produces: search-time fields the detections (Task 15) and debriefs rely on:

| Data | Fields |
|---|---|
| Windows XML (all) | `EventCode`, `signature_id` |
| Windows 4624/4625 | `user`, `src_ip`, `dest`, `Logon_Type`, `action` (`success`/`failure`) |
| Windows 4688 and Sysmon 1 | `process_name`, `process` (command line), `parent_process_name`, `process_path` |
| Sysmon 3 | `dest_ip`, `dest_port`, `src_ip` |
| Sysmon 22 | `query` |
| Sysmon 10 | `TargetImage`, `GrantedAccess`, `SourceImage` |
| FortiGate | `src`, `dest`, `src_port`, `dest_port`, `action` (accept/close → `allowed`; deny/block → `blocked`), `bytes_in`, `bytes_out`, `user` |
| FortiGate utm | `url`, `category` (web filter), `signature` (intrusion prevention, from `attack`) |
| Entra | `user`, `src_ip`, `action`, `app`, `src_country` |
| Microsoft 365 | `user`, `src_ip`, `Operation`, `Workload` |

Approach for the XML data fields: a transform with `REGEX = <Data Name='([^']+)'>([^<]*)</Data>`, `FORMAT = $1::$2` and `MV_ADD = true`, plus system-field regexes. Then `FIELDALIAS`/`EVAL` per source (props stanzas `[source::XmlWinEventLog:...]`) and per sourcetype. Use `KV_MODE = json` for the cloud sourcetypes.

- [ ] **Step 1: Write the failing e2e test**

```python
SAMPLES = [...]  # (name, builder(world) -> Event, unique_search, expected: dict[field, value]) for 4624, 4625, 4688,
                 # sysmon 1, sysmon 3, sysmon 22, sysmon 10, 4104, fortigate traffic, fortigate vpn, fortigate web filter, fortigate ips, signin, New-InboxRule
@pytest.mark.splunk
@pytest.mark.parametrize("name,build,find,expected", SAMPLES)
def test_fields_extracted(name, build, find, expected, hec, search, world):
    # send; wait until `find` matches; rows = search.export(f"{find} | table {' '.join(expected)} client")
    # assert rows[0][k] == v for each expected item, and rows[0]["client"] == the sample's client
```

`find` uses natural unique fields only: `EventRecordID`, `sessionid`, `properties.id` or `Id`.

- [ ] **Step 2: Run it to verify it fails**

Run: `pytest -m splunk tests/e2e/test_field_extraction.py -v`
Expected: FAIL (fields missing)

- [ ] **Step 3: Write `props.conf` and `transforms.conf`**

Then reload the app: `docker compose restart splunk`, or hit the `/services/apps/local/siemsim/_reload` endpoint.

- [ ] **Step 4: Run it to verify it passes**

Run: `pytest -m splunk tests/e2e/test_field_extraction.py -v`
Expected: PASS for all 14 samples

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add Splunk field extractions matching the official add-ons' field names"
```

### Task 6: On-premises actions (logons, processes, admin changes)

**Files:**
- Create: `src/siemsim/actions/{__init__,context,logon,process,admin}.py`
- Test: `tests/actions/test_onprem.py`; extend the root `conftest.py` with the `ctx` fixture

**Interfaces:**
- Consumes: the World model, `RecordCounter`, the renderers and `parse_fields`
- Produces:
  - Context types:
    - `ProcInfo(host: str, pid: int, guid: str, image: str, command_line: str, user: str)`
    - `ProcessTable` with `session_root(host: Host, user: str, day: date) -> ProcInfo` (explorer.exe) and `service(host: Host, image: str) -> ProcInfo`
    - `ActionContext(world: World, tz: ZoneInfo, records: RecordCounter, procs: ProcessTable, rng: Random)`
  - Logons:
    - `interactive_logon(ctx, person, host, at) -> EventGroup`
    - `failed_logon(ctx, account, domain, host, at, src_ip, logon_type, status, sub_status) -> EventGroup`
    - `network_logon(ctx, account, domain, target, at, src_ip, src_host, auth: str) -> EventGroup`
    - `rdp_logon(ctx, account, domain, target, at, src_ip) -> EventGroup`
    - `logoff(ctx, person, host, at) -> EventGroup`
    - `account_lockout(ctx, person, at, caller_host) -> EventGroup`
  - Processes:
    - `process_start(ctx, host, parent: ProcInfo, image, command_line, at, user=None, integrity="Medium") -> tuple[EventGroup, ProcInfo]`
    - `powershell_script(ctx, host, user, script_text, at) -> EventGroup`
    - `process_access(ctx, host, source: ProcInfo, target_image, granted_access, at) -> EventGroup`
    - `file_created(ctx, host, proc, path, at) -> EventGroup`
    - `registry_set(ctx, host, proc, key, value, at) -> EventGroup`
  - Admin changes:
    - `group_member_added(ctx, actor_account, actor_domain, member, group, host, at) -> EventGroup`
    - `user_created(ctx, actor_account, actor_domain, new_account, host, at) -> EventGroup`
    - `password_reset(ctx, actor_account, actor_domain, target_account, host, at) -> EventGroup`
    - `service_installed(ctx, host, service_name, image_path, account, at) -> EventGroup`
    - `scheduled_task_created(ctx, host, actor_account, task_name, command, at) -> EventGroup`
    - `log_cleared(ctx, host, actor_account, at) -> EventGroup`

Rules:
- Each action emits every event that real systems would log for it, and only on hosts with `logs_endpoint` (DCs always log). Domain users authenticate at a DC (4768/4769 or 4776). Cloud-only users show `TargetDomainName = "AzureAD"`.
- Group IDs: 4732 for local groups, 4728 for domain global groups, 4756 for universal groups.
- PowerShell scripts over 16,000 characters split across several 4104 events that share one `ScriptBlockId`.
- Events in one group fall within 2 seconds of each other, with millisecond jitter.
- `ProcessTable` derives pids and GUIDs from a hash of its arguments, so nothing needs persisting across restarts.

- [ ] **Step 1: Write the failing tests**

```python
def test_interactive_logon_domain_user(ctx, world, T)   # mfg user with a logging workstation: 4624 LogonType 2 on the
                                                        # workstation (TargetUserName == sam, TargetDomainName "IRONVALE")
                                                        # plus 4768 on a DC; all validate; spread <= 2 s
def test_interactive_logon_cloud_user(ctx, world, T)    # dental user: TargetDomainName "AzureAD"; no DC events
def test_nonlogging_workstation_only_dc_events(ctx, world, T)
def test_failed_logon_status_codes(ctx, world, T)       # 4625 Status 0xC000006D, SubStatus 0xC000006A
def test_process_start_links_parent_and_child(ctx, world, T)  # Sysmon 1 ParentProcessGuid == parent.guid,
                                                        # ProcessGuid == child.guid; 4688 NewProcessName == image; pids differ
def test_powershell_script_splits_long_scripts(ctx, world, T)  # 40,000 chars -> MessageTotal == 3, one ScriptBlockId
def test_admin_actions_event_codes(ctx, world, T)       # Administrators -> 4732; Domain Admins -> 4728; 4720; 4697; 4698; 1102
def test_record_ids_increase_across_actions(ctx, world, T)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/actions/test_onprem.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Implement the context, logon, process and admin actions**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/actions/test_onprem.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add on-premises actions that log consistently across sources"
```

### Task 7: Network and cloud actions

**Files:**
- Create: `src/siemsim/actions/{network,cloud}.py`
- Test: `tests/actions/test_network_cloud.py`

**Interfaces:**
- Produces:
  - `outbound_session(ctx, src_host, dst_ip, dst_port, at, *, proc: ProcInfo | None = None, dns_name: str | None = None, dst_country: str = "US", service: str = "HTTPS", sent: int | None = None, rcvd: int | None = None, duration: int | None = None, action: str = "accept") -> EventGroup`
  - `inbound_session(ctx, client, src_ip, src_country, dst_host, dst_port, at, action) -> EventGroup`
  - `vpn_login(ctx, client, account, src_ip, src_country, at, success: bool) -> EventGroup`
  - `web_filter_hit(ctx, src_host, url, category, at, action: str = "blocked") -> EventGroup`
  - `ips_hit(ctx, client, src_ip, src_country, dst_host, dst_port, signature, at, action: str = "dropped") -> EventGroup`
  - `cloud_signin(ctx, person, at, ip, country, city, *, app="Office 365 Exchange Online", success=True, error_code=0, mfa=None, interactive=True, user_agent=None) -> EventGroup`
  - `m365_operation(ctx, person, at, operation, workload, client_ip, extra=None) -> EventGroup`

Rules:
- An outbound session from a logging host with `dns_name` emits Sysmon 22, then Sysmon 3, then FortiGate traffic, in that time order. The traffic record has `srcip` = host IP, `trandisp="snat"` and `transip` = client egress IP.
- Non-logging hosts produce firewall traffic only.
- Inbound sessions target the client's egress IP, with a `srccountry` name.

- [ ] **Step 1: Write the failing tests**

```python
def test_outbound_session_consistent_across_sources(ctx, world, T)  # QueryName == dns_name; DestinationIp == dst_ip;
                                                                    # Image == proc.image; fw srcip == host.ip, dstip == dst_ip,
                                                                    # transip == egress_ip; dns <= sysmon3 <= fw by time
def test_outbound_from_nonlogging_host_is_firewall_only(ctx, world, T)
def test_inbound_denied_session(ctx, world, T)   # action "deny"; srcip given; dstip == egress_ip; srccountry == COUNTRY_NAMES[given code]
def test_vpn_login_success_and_failure(ctx, world, T)  # subtype "vpn"; action "tunnel-up" / "ssl-login-fail"
def test_cloud_signin_success_and_failure(ctx, world, T)  # errorCode 0 / 50126 with failureReason; location as given; upn
def test_utm_hits(ctx, world, T)                 # web filter: fortigate_utm, subtype "webfilter", url and category as given;
                                                 # IPS: subtype "ips", attack as given; all validate
def test_m365_operation_shape(ctx, world, T)     # Operation, UserId == upn, ClientIP; validate == []
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/actions/test_network_cloud.py -v`
Expected: FAIL

- [ ] **Step 3: Implement the network and cloud actions**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/actions -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add network and cloud actions"
```

### Task 8: Workday rhythm and people's activity

**Files:**
- Create: `src/siemsim/timeutil.py`, `src/siemsim/activity/{__init__,rhythm,people}.py`
- Test: `tests/activity/test_rhythm.py`, `tests/activity/test_people.py`

**Interfaces:**
- Produces:
  - `workday_weight(local: datetime) -> float`, returning 0–1
  - `curve_integral(start: datetime, end: datetime, tz: ZoneInfo) -> float` (sum of weights per minute)
  - `DayPlan(arrive: datetime | None, leave: datetime | None, lunch: tuple[datetime, datetime] | None, travel_country: str | None, mistypes: int)`
  - `day_plan(seed: int, person: Person, day: date, tz: ZoneInfo) -> DayPlan`
  - In `timeutil.py`: `TimeWindow(start: datetime, end: datetime)` (UTC, half-open; used everywhere after) and `utcnow() -> datetime`
  - `people_activity(ctx, client: Client, window: TimeWindow) -> list[EventGroup]`

Pinned values (my call):
- Weekday weight ≥ 0.9 at 10:30, below that at 12:30, ≤ 0.06 at 03:00. Saturday ≤ 0.2 at 10:30.
- Absence: weekends, plus about 3% on weekdays.
- About 0.5% of staff-days involve travel to a country other than `home_country`.
- Activity during work hours: app launches from explorer (browsers, Outlook, Teams, Office, Acrobat, a line-of-business app), web sessions (with occasional web-filter blocks), Teams and printer traffic, file-share logons for domain users, cloud sign-ins and file operations, and mistyped passwords (0–3 failures before success).
- About once a day at mfg, a run of mistypes ends in a lockout (4740), then a helpdesk reset (4724) and a successful logon.
- People act only between their `hired` and `leaves` dates.

- [ ] **Step 1: Write the failing tests**

```python
def test_workday_weight_shape(tz)              # the four pinned inequalities
def test_day_plan_deterministic_and_varied(world, tz)  # same inputs -> equal; mfg arrivals span >= 60 minutes
def test_weekend_mostly_absent(world, tz)      # Saturday 2026-12-12: >= 85% of staff have arrive None
def test_people_activity_in_window_and_valid(ctx, world)  # law, 10:00-11:00 Chicago Wed: every event inside the window,
                                                          # all validate, >= 1 cloud sign-in, >= 1 process start
def test_morning_logons(ctx, world)            # law, 07:30-09:30: >= 30 events of 4624 with LogonType in {2, 11}
def test_quiet_at_night(ctx, world)            # law event count 02:00-03:00 <= 5% of 10:00-11:00
def test_no_activity_outside_employment(ctx, world)  # someone hired after the window: no events name them
def test_travel_shows_in_signins(ctx, world, tz)  # some person-day with travel_country: that day's sign-ins use it
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/activity -v`
Expected: FAIL

- [ ] **Step 3: Implement the rhythm, day plans and people's activity**

Day plans are seeded with `Random(f"{seed}:{person.id}:{day}")`. Within-window activity uses Poisson draws scaled by `workday_weight` and the number of people present.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/activity -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add workday rhythm and per-person daily activity"
```

### Task 9: IT operations and deliberate lookalikes

**Files:**
- Create: `src/siemsim/activity/{it_ops,lookalikes}.py`
- Test: `tests/activity/test_it_ops.py`, `tests/activity/test_lookalikes.py`

**Interfaces:**
- Produces: `it_activity(ctx, window: TimeWindow) -> list[EventGroup]`, `lookalike_activity(ctx, window: TimeWindow) -> list[EventGroup]`

Pinned (my call):

| Activity | Details |
|---|---|
| Patching | Patch Tuesday is the 2nd Tuesday. Installs run that evening and overnight: `TiWorker.exe`, `MoUsoCoreWorker.exe`, `msiexec.exe`. No 4697 (updates don't install services) |
| RMM | The agent is `C:\Program Files (x86)\NinjaRMMAgent\NinjaRMMAgent.exe`. It runs PowerShell with `-EncodedCommand` during business hours |
| Backups | Nightly backups 01:00–03:00 by `svc_backup`, as network logons on `MFG-FS01`/`MFG-FS02` |
| Vulnerability scan | Weekly, Wednesday 01:00–03:00, from `MFG-SCAN01` |
| MSP technicians | Accounts `rmit-<first initial><last>`. They RDP to servers during business hours |
| Remote support | Technicians open remote-support sessions on user workstations: the support agent's process start plus an outbound session to its relay. Real product names are fine (spec §5) |
| Hires and leavers | On a `hired` date an IT admin creates the account during business hours (4720, 4722, group adds; `Add user.` for cloud-only clients). On a `leaves` date the account is disabled (4725; `Disable account.`) |

Lookalike groups are `essential`, so the data budget never thins them. Their rates are pinned (my call; Task 15's calibration test checks the result):
- stale-password bursts, from a workstation with an old saved password: ten or more failures followed by a success, about 2 a day across all clients
- a shared nonprofit account signing in from several states: about 1 a day
- software-deployment service installs (4697): about 2 a day across all clients
- an MSP technician running an encoded PowerShell command by hand: about 1 a day
- travel sign-ins come from Task 8's travel days

- [ ] **Step 1: Write the failing tests**

```python
def test_patch_tuesday(ctx, world)          # Dec 8 18:00 - Dec 9 06:00 Chicago: >= 20 starts of TiWorker.exe or
                                            # MoUsoCoreWorker.exe; same window Dec 15-16: < 2; no 4697 in either
def test_rmm_encoded_powershell(ctx, world) # weekday 09:00-17:00: >= 1 Sysmon 1 with ParentImage ending
                                            # "NinjaRMMAgent.exe" and CommandLine containing "-EncodedCommand"
def test_nightly_backup_logons(ctx, world)  # 01:00-03:00: 4624 LogonType 3 TargetUserName "svc_backup" on MFG-FS01
def test_weekly_scan(ctx, world)            # Wed 01:00-03:00 Chicago: >= 100 fw denies from MFG-SCAN01's IP; Thu: < 10
def test_msp_tech_rdp(ctx, world)           # weekday: >= 1 event 4624 LogonType 10 with TargetUserName starting "rmit-" on a server
def test_remote_support_session(ctx, world)  # weekday: >= 1 support-agent process start with its outbound session
def test_hire_and_leaver_events(ctx, world)  # hired date: 4720 for the account in business hours; leaves date: 4725
                                            # and no later logons
def test_lookalikes_week(ctx, world)        # 7 days: >= 1 sign-in country != home_country; >= 1 run of >= 10 failures then
                                            # success for one account; >= 1 encoded RMM PowerShell; >= 1 event 4697;
                                            # >= 1 hand-run encoded command by an rmit- account; >= 1 lockout (4740)
                                            # followed by a reset (4724) of the same account
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/activity -v`
Expected: the new tests FAIL

- [ ] **Step 3: Implement IT operations and lookalikes**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/activity -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add IT operations noise and deliberate lookalikes"
```

### Task 10: Baseline engine, store and the daily data budget

**Files:**
- Create: `src/siemsim/activity/engine.py`, `src/siemsim/db.py`, `src/siemsim/generator/budget.py`
- Test: `tests/activity/test_engine.py`, `tests/activity/test_volume.py`, `tests/test_db.py`, `tests/generator/test_budget.py`; extend the root `conftest.py` with the `store` fixture

**Interfaces:**
- Produces:
  - `BaselineEngine(world, tz, records: RecordCounter, procs: ProcessTable, seed: int)` with `.generate(window: TimeWindow, density: float = 1.0) -> list[EventGroup]`
  - `Store(path: Path)`:
    - setup: `.migrate()`
    - metadata: `.get_meta(key) -> str | None`, `.set_meta(key, value)`
    - ledger: `.ledger_used(day: str) -> int`, `.ledger_add(day: str, nbytes: int)`
  - `BudgetGovernor(daily_budget_bytes: int, store: Store, tz: ZoneInfo)` with `.allowance(window, *, backfill=False) -> int`, `.admit(groups, allowance, rng) -> list[EventGroup]` and `.record(nbytes: int, at: datetime)`
  - `BACKFILL_SHARE = 0.5`

Rules:
- `generate` is deterministic for a given window and starting `RecordCounter` state (`Random(f"{seed}:{window.start.isoformat()}")`). It returns `people_activity` for every client plus `it_activity` and `lookalike_activity`, with groups sorted by first event time.
- Budget accounting:
  - The license day is the UTC calendar day.
  - Live allowance = remaining budget × (curve over the window ÷ curve from the window start to the end of the UTC day).
  - Backfill allowance is spread over the backfill period by the curve, and its total is ≤ `BACKFILL_SHARE` × the remaining budget.
- `admit` keeps every `essential` group, then keeps whole non-essential groups (randomly chosen) until the allowance is used up.
- Volume target (my call): at density 1.0, an ordinary weekday's baseline comes to 300–420 MB of `_raw`, so the governor rarely has to thin it. Sources are shaped the way MSPs keep SIEM volume down: Sysmon filtered the way common community configs filter it, and firewall traffic logged once per session, at session end.

- [ ] **Step 1: Write the failing tests**

```python
def test_generate_deterministic(world, tz)          # two fresh engines, same window -> identical raw sequences
def test_generate_sorted_and_valid(world, tz)       # 10:00-10:10 Wed: groups sorted; every event validates
def test_density_scales_activity(world, tz)         # bytes(density 0.5) / bytes(density 1.0) in [0.35, 0.7]
@pytest.mark.slow
def test_weekday_volume_near_budget(world, tz)      # a whole Thursday at density 1.0, generated an hour at a time and
                                                    # discarded: 300 MB <= total raw bytes <= 420 MB
def test_store_migrate_idempotent(tmp_path); def test_meta_roundtrip(store)
def test_live_day_stays_within_budget(store, tz)    # stub groups at 2x budget along the curve, 144 ten-minute windows ->
                                                    # admitted total <= 400_000_000; 10-11 am admitted > 3 x 2-3 am
def test_essential_groups_pass_when_budget_exhausted(store, tz)
def test_backfill_uses_at_most_half_of_remaining(store, tz)
def test_three_backfills_in_one_day_stay_within_budget(store, tz)  # 3 x (24 h backfill + 1 h live) -> day total <= budget
def test_ledger_persists_across_reopen(tmp_path)
def test_new_utc_day_resets_allowance(store, tz)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/activity/test_engine.py tests/test_db.py tests/generator/test_budget.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `BaselineEngine`, `Store` and `BudgetGovernor`**

`db.py` holds a `SCHEMA` list of `CREATE TABLE IF NOT EXISTS` statements: `meta(key PK, value)` and `ledger(day PK, bytes)`. Later tasks append their tables to it. Use one connection with a lock, and WAL mode.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/activity tests/test_db.py tests/generator -v && pytest -m slow tests/activity/test_volume.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add baseline engine, SQLite store and daily data budget"
```

### Task 11: Generator loop (live ticks, backfill, gaps)

**Files:**
- Create: `src/siemsim/generator/loop.py`
- Test: `tests/generator/test_loop.py`, `tests/e2e/test_generator_e2e.py`

**Interfaces:**
- Consumes: `EventSink`, `BaselineEngine`, `BudgetGovernor`, `Store`
- Produces:
  - `IncidentSource` protocol: `due(window: TimeWindow) -> list[EventGroup]`, `on_gap(gap: timedelta) -> None`
  - `NullIncidents`
  - `GeneratorLoop(*, store, sink: EventSink, baseline, governor, incidents: IncidentSource, records: RecordCounter, tick_seconds=10, clock=utcnow, sink_ready_timeout_s=900)` with `.startup() -> None`, `.tick() -> int` (bytes sent) and `.run_forever(stop: threading.Event) -> None`
  - Constants `MAX_BACKFILL = timedelta(hours=24)`, `GAP_PAUSE = timedelta(minutes=5)`; Store meta keys `watermark` and `record_counters`

Rules:
- `startup` waits on `sink.wait_ready`, retrying with logged progress and never crashing. It applies the gap rule below, then backfills from `max(watermark or now − 24 h, now − 24 h)` to now in 15-minute chunks, asking `incidents.due` for each chunk as a live tick would.
- `tick` generates `[watermark, now)`, asks `incidents.due`, admits through the governor and sends. Only after a successful send does it record bytes, advance the watermark and persist the record counters. If `now − watermark > GAP_PAUSE`, it calls `incidents.on_gap(now − watermark)` before generating.
- Every window passes `density = clamp(allowance ÷ expected, 0.05, 1.0)` to the baseline. `expected` comes from a running estimate of bytes per unit of curve weight at density 1 (meta key `bytes_per_weight`, updated after each window). `admit` only trims any overshoot, because dropping whole groups afterwards leaves gaps in EventRecordIDs and sessions.

- [ ] **Step 1: Write the failing tests**

```python
def test_startup_waits_for_hec_then_backfills(store, world, tz)  # FakeSink ready on the 3rd poll; watermark 3 h ago ->
                                                                 # sent event times within [now-3h, now); watermark == now
def test_first_start_backfills_24h(store, world, tz)
def test_gap_over_24h_backfills_only_24h(store, world, tz)
def test_tick_sends_window_and_advances_watermark(store, world, tz)
def test_tick_after_gap_calls_on_gap(store, world, tz)  # watermark 30 min ago -> on_gap(~30 min); 2 min ago -> not called
def test_sink_failure_keeps_watermark_and_resends(store, world, tz)  # HecError -> watermark unchanged; next tick sends
                                                                     # the identical events
def test_record_counters_persist_between_loops(store, world, tz)
def test_density_follows_allowance(store, world, tz)  # fresh day: density 1.0; 90% of the day's budget spent: density < 0.5
```

```python
# tests/e2e/test_generator_e2e.py
@pytest.mark.splunk
def test_five_minutes_reach_all_indexes(hec, search, tmp_path)  # tick over Wed 10:00-10:05 Chicago, then
                                                                # `| tstats count where index IN (wineventlog,sysmon,firewall,o365) by index`
                                                                # returns all four with count > 0
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/generator/test_loop.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `GeneratorLoop`**

- [ ] **Step 4: Run the unit and e2e tests to verify they pass**

Run: `pytest tests/generator -v && pytest -m splunk tests/e2e/test_generator_e2e.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add generator loop with backfill and gap detection"
```

### Task 11b: First run on your PC (logs only)

This is a checkpoint. After this task, `docker compose up -d` on the Windows PC streams realistic logs into Splunk. The user can start practicing searches, and any Windows or WSL problems surface early.

**Files:**
- Create: `Dockerfile`, `settings.toml`, `README.md` (first version), `src/siemsim/settings.py`, `src/siemsim/cli.py`, `src/siemsim/splunk/admin.py`
- Modify: `docker-compose.yml` (add the `sim` service)
- Test: `tests/test_settings.py`, `tests/test_cli.py`, `tests/test_packaging.py`, `tests/splunk/test_admin.py`, `tests/e2e/test_compose_logs.py`

**Interfaces:**
- Consumes: `GeneratorLoop`, `NullIncidents`, `BaselineEngine`, `BudgetGovernor`, `HecClient`, `Store`, `build_world`
- Produces:
  - `Settings` (sections `world`, `budget`, `shift`, `splunk`, `storage`, `paths`, matching `settings.toml`) and `load_settings(path: Path) -> Settings`
  - `siemsim generate` (runs the generator loop alone with `NullIncidents`; `--once` runs a single tick) and `siemsim check-splunk` (reports whether HEC and search answer)
  - `world_seed(store: Store, settings: Settings) -> int`: a non-zero `world.seed` wins; otherwise a random seed is picked on first start and kept in meta key `world_seed`
  - `world_epoch(store: Store) -> date`: the UTC date of the first start, kept in meta key `world_epoch`
  - `apply_storage_cap(search: SplunkSearch, total_gb: int) -> None` in `splunk/admin.py`:
    - splits the cap across the indexes (wineventlog 45%, sysmon 25%, firewall 17.5%, o365 12.5%)
    - POSTs each share as `maxTotalDataSizeMB` to `/servicesNS/nobody/siemsim/data/indexes/<index>`
    - `generate` and, later, `serve` call it at startup

Pinned:
- Settings:
  - defaults: `world.seed = 0`, `world.timezone = ""` (taken from the browser in Task 22; `generate` uses UTC until then), `budget.daily_mb = 400`, `shift.default_length_min = 90`, `shift.default_tier = 1`, `storage.splunk_max_gb = 20`, `paths.db = "/data/siemsim.db"`, `paths.detections = "/app/detections"`, `splunk.hec_url = "http://splunk:8088"`, `splunk.api_url = "http://splunk:8089"` (or https, per Task 1), `splunk.web_url = "http://localhost:8000"`
  - validation: `daily_mb` at most 450, timezone empty or a valid IANA name, tier in {1, 2}, length in {60, 90, 120}, `splunk_max_gb` from 5 to 500
  - the settings path comes from env `SIEMSIM_SETTINGS`, default `settings.toml`
- `Dockerfile`: `python:3.12-slim`, `pip install .`, `CMD ["siemsim", "generate"]`. Task 24 switches it to `serve`.
- `name: siemsim` at the top of the compose file, so volume names don't depend on the folder name.
- Compose `sim` service:
  - built from `.`, `depends_on: splunk`
  - volumes: `sim-data:/data`, `./detections:/app/detections`, `./settings.toml:/app/settings.toml:ro`, plus `splunk-etc:/splunk-etc:ro` only if Task 1 needed the CA fallback
  - no published ports yet
- Named volumes: `splunk-etc`, `splunk-var`, `sim-data`.
- The first README covers:
  - requirements: Windows 10/11, Docker Desktop with WSL 2, 16 GB of memory, about 25 GB of disk
  - start: `docker compose up -d`, then Splunk at `http://localhost:8000`; the first start downloads about 2.3 GB
  - WSL memory: `%UserProfile%\.wslconfig`
  - the indexes, and a few starter searches

- [ ] **Step 1: Write the failing tests**

```python
def test_load_settings_defaults(tmp_path); def test_settings_reject_budget_over_450(tmp_path)
def test_settings_reject_unknown_timezone(tmp_path); def test_settings_reject_tier_3(tmp_path)
def test_world_seed_picked_once_and_kept(tmp_path)  # seed 0: first call picks a non-zero seed, second call returns the
                                                    # same; settings seed 42 -> 42
def test_apply_storage_cap_splits_by_share()      # MockTransport: 20 GB -> four POSTs; wineventlog 9216; sum == 20480
def test_generate_once_with_fake_sink(tmp_path)     # `generate --once` with a FakeSink -> events sent, watermark set
def test_compose_config_valid()           # `docker compose config -q` exits 0 (skip if docker is missing)
def test_ports_bound_to_localhost()       # `docker compose config --format json`: every published port's host_ip == "127.0.0.1"
def test_splunk_service_matches_spec()    # image "splunk/splunk:10.9.0"; SPLUNK_START_ARGS / SPLUNK_GENERAL_TERMS /
                                          # SPLUNK_LICENSE_URI exactly as in Global Constraints
def test_gitattributes_forces_lf()
@pytest.mark.splunk
def test_compose_streams_logs()           # `docker compose up -d --build`; within 10 min, tstats over the four indexes
                                          # shows count > 0 for each
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/test_settings.py tests/test_cli.py tests/test_packaging.py -v`
Expected: FAIL

- [ ] **Step 3: Implement settings, the CLI, the Dockerfile, the compose service and the first README**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/test_settings.py tests/test_cli.py tests/test_packaging.py tests/splunk -v && pytest -m splunk tests/e2e/test_compose_logs.py -v`
Expected: PASS

- [ ] **Step 5: Commit, push, and give the user the checkpoint**

```bash
git add -A && git commit -m "Run the generator in Docker Compose so logs stream into Splunk"
```

Push the branch, and tell the user they can pull it and run `docker compose up -d` on their PC to start searching while the console is built.

### Task 12: Incident engine core (no scenario content)

**Files:**
- Create: `src/siemsim/engine/{__init__,family,spl,attack,registry,scheduler,contract}.py`, `src/siemsim/scenarios/__init__.py` (registers nothing yet)
- Test: `tests/engine/test_spl.py`, `tests/engine/test_attack.py`, `tests/engine/test_scheduler.py`, `tests/engine/test_family_contract.py` (with a test-only dummy family)

**Interfaces:**
- Produces:
  - Truth and plan types:
    - `KeyEvent(at: datetime, host: str, source: str, description: str, spl: str)`
    - `IntelEntry(indicator: str, kind: str, verdict: str, summary: str, tags: tuple[str, ...], first_seen: date | None, country: str | None)`. `kind` is `ip|domain|hash`; `verdict` is `malicious|suspicious|clean|unknown`.
    - `IncidentTruth`:
      - `family_id`, `title`, `expected_verdict: Literal["malicious","benign"]`, `client`
      - `users: set[str]` (person ids), `hosts: set[str]`, `external: set[str]`
      - `initial_access: str | None`, `techniques: list[str]`, `key_events: list[KeyEvent]`
      - `explanation: str`, `ideal_response: list[str]`, `hints: list[str]`
    - `PlannedStage(seq: int, at: datetime, name: str, techniques: tuple[str, ...], entities: frozenset[str], emit: Callable[[StageContext, datetime], list[EventGroup]])`
      - `entities` are the person ids and host names the stage involves.
      - `emit` receives the stage's current time, which a pause may have moved.
    - `IncidentPlan(incident_id, family_id, is_twin, client, tier, plan_seed, start, latest_end, stages, truth, intel: list[IntelEntry])`
  - Stage and family protocols:
    - `StageContext(action: ActionContext, truth: IncidentTruth)` with `.key(event: Event, description: str)`, which appends a `KeyEvent` using `spl_for(event)`
    - `Family` protocol: `family_id: str`, `tiers: frozenset[int]`, `plan(world, rng: Random, start: datetime, latest_end: datetime, tier: int, twin: bool, incident_id: str) -> IncidentPlan`
  - Helpers:
    - `spl_for(event: Event) -> str`
    - `attacker_ip(rng) -> tuple[str, str]` (address and country, from `external_ip`), `lookalike_domain(rng, domain) -> str`, `fake_sha256(rng) -> str`
    - `attacker_intel(indicator, kind, rng, summary, tags) -> IntelEntry`, with `ATTACKER_KNOWN_SHARE = 0.6`
  - Registry and scheduling:
    - `register(family)`, `families() -> list[Family]`, `get_family(family_id) -> Family`, `load_builtin_families()` (imports `siemsim.scenarios`)
    - `ShiftSpec(start: datetime, length_min: int, tier: int, seed: int)`
    - `plan_shift(world, spec, families, *, first_offset: timedelta | None = None) -> list[IncidentPlan]`
    - `INCIDENTS_PER_HOUR = {1: 2.0, 2: 1.5}`, `REAL_SHARE = {1: 0.5, 2: 0.6}`
  - Contract: `check_family(family, world, seeds=range(20)) -> list[str]`

Pinned:
- `spl_for` formats:

  | Source | Format |
  |---|---|
  | XML | `index={index} host="{host}" source="{source}" EventRecordID={rid}` |
  | FortiGate traffic | `index=firewall sourcetype=fortigate_traffic host="{fw}" sessionid={sid}` |
  | FortiGate event or utm | `... eventtime={eventtime}` |
  | Entra | `index=o365 sourcetype="azure:monitor:aad" "properties.id"="{id}"` |
  | Microsoft 365 | `index=o365 sourcetype="o365:management:activity" Id="{id}"` |

- Scheduler:
  - count = max(1, round(rate × hours))
  - at least one real incident
  - starts uniform in [start + 5 min, start + length − 25 min], or exactly `start + first_offset` for the first incident when given
  - `latest_end = shift start + length − 10 min`, so every incident finishes inside the shift
  - at most 2 incidents per client
  - `incident_id = f"inc-{spec.seed:x}-{n}"` (internal only)
- `check_family` asserts, across seeds, tiers and twin flags:
  - the plan is deterministic
  - stage times strictly increase within [start, latest_end], tested with latest_end both 15 and 75 minutes after start
  - tier 1 has exactly 1 stage and tier 2 has ≥ 3
  - every stage emits ≥ 1 event and every event validates
  - each stage's events come from ≥ 2 distinct `source` values (spec §7.4: each stage writes into several sources)
  - every non-twin stage records ≥ 1 key event
  - truth users and hosts exist in `world`, belong to the incident's client and are employed at `start`
  - every truth host has `logs_endpoint`
  - the union of the stages' `entities` equals truth users plus hosts
  - `expected_verdict` matches the twin flag
  - techniques exist in the bundled ATT&CK list (Task 14). Until then, check the `T\d{4}(\.\d{3})?` format.
  - no raw text contains the incident id, the family id or any of the words `twin`, `scenario`, `attack`, `malicious`, `evil`, `hacker` (case-insensitive)
  - fewer than 10% of incident events fall exactly on a whole second
  - across 20 seeds: ≥ 5 distinct victim sets and ≥ 5 distinct stage-gap patterns
  - 3 hints when tier 1 is supported
  - `ideal_response` has ≥ 2 items

- [ ] **Step 1: Write the failing tests**

```python
def test_spl_for_each_source(world, T)              # exact strings per the format table, for one event of each kind
def test_attacker_ips_share_pool_with_home_ips()    # 1,000 draws: is_global and not is_excluded
def test_attacker_intel_known_share()               # 1,000 draws: malicious|suspicious share in [0.55, 0.65]
def test_lookalike_domain_resembles()               # != "ironvale.com"; edit distance <= 3
def test_incident_counts(world)                     # tier 1, 90 min -> 3; tier 2, 120 min -> 3; tier 1, 60 min -> 2
def test_at_least_one_real_incident(world)          # 50 seeds
def test_incident_starts_within_bounds(world)
def test_first_offset_places_first_incident(world)  # first_offset=60 s -> plans[0].start == start + 60 s
def test_plans_finish_before_shift_end(world)       # every plan's last stage <= shift start + length - 10 min
def test_at_most_two_incidents_per_client(world)
def test_plan_shift_deterministic(world)
def test_dummy_family_passes_contract(world)        # tests-only DummyFamily -> check_family(...) == []
def test_contract_catches_leaky_family(world)       # a DummyFamily that writes its family id into raw -> problems non-empty
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/engine -v`
Expected: FAIL

- [ ] **Step 3: Implement the engine modules**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/engine -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add incident engine core, shift scheduler and family contract"
```

### Task 13: Incident runner (persistence, stages, restarts, gaps)

**Files:**
- Create: `src/siemsim/engine/runner.py`; append the tables `shifts`, `incidents`, `stages`, `pending_events`, `key_events` and `intel` to `db.py`
- Test: `tests/engine/test_runner.py`

**Interfaces:**
- Consumes: `IncidentPlan`, `StageContext`, `Store`, `IncidentSource` (Task 11)
- Produces:
  - `IncidentRunner(world, store, tz, records, procs)` implements `IncidentSource` and adds `.activate(plans, shift_id: int)`, `.restore()` and `.end_shift(shift_id)` (marks pending stages `skipped`)
  - Store methods:
    - shifts: `create_shift(started_at, planned_end, tier, length_min) -> int`, `active_shift() -> ShiftRecord | None`, `end_shift_record(shift_id, at)`
    - incidents: `incidents_for_shift(shift_id) -> list[IncidentRecord]`, `incident(incident_id) -> IncidentRecord`
    - truth and intel: `key_events(incident_id) -> list[KeyEvent]`, `intel_put(entry)`, `intel_get(indicator) -> IntelEntry | None`
  - Records:
    - `ShiftRecord(id, started_at, planned_end, ended_at, tier, length_min, paused_seconds, status)`
    - `StageRecord(seq, at, name, status, techniques: tuple[str, ...], entities: frozenset[str])`
    - `IncidentRecord(id, shift_id, family_id, is_twin, client, tier, plan_seed, start_at, latest_end, end_at, status, truth: IncidentTruth, stages: list[StageRecord])`

Rules:
- Stages persist as `(incident_id, seq, at, name, status ∈ planned|ran|skipped, techniques, entities)`.
- `due` runs planned stages with `at` inside the window, oldest first. It marks them `ran`, stores their key events and returns their groups with `essential=True`. Events stamped after the window's end go into `pending_events` (serialized `Event`s). A later `due` returns them once their time arrives, so nothing reaches Splunk before it happens.
- `restore` re-plans active incidents from `family_id` + `plan_seed` + `start` + `latest_end` + `tier` + `is_twin`. It takes stage times from the `stages` table (a pause may have moved them) and skips stages already `ran`.
- `on_gap(gap)` moves every planned stage at or after the gap start, those incidents' `end_at`, and the active shift's `planned_end` by `gap`, and adds `gap` to `paused_seconds`. Pending events keep their timestamps and go out late, like delayed log delivery.

- [ ] **Step 1: Write the failing tests**

```python
def test_activate_persists_incidents_stages_and_intel(store, world, tz)
def test_due_runs_stages_in_window_once(store, world, tz)
def test_due_records_key_events_with_spl(store, world, tz)
def test_restore_replans_and_skips_ran_stages(store, world, tz)  # interrupted run == uninterrupted run, event for event
def test_gap_moves_pending_stages_and_shift_end(store, world, tz)  # on_gap(30 min) -> pending stages +30 min,
                                                                   # planned_end +30 min, paused_seconds == 1800
def test_stage_events_after_window_wait_in_pending(store, world, tz)  # a stage spanning 10 min: due() over its first
                                                                     # minute returns only that minute; later windows the rest
def test_restore_uses_moved_stage_times(store, world, tz)  # on_gap, then a fresh runner's restore keeps the moved times
def test_end_shift_skips_pending_stages(store, world, tz)
def test_incident_groups_are_essential(store, world, tz)
```

Use the tests-only `DummyFamily` from Task 12.

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/engine/test_runner.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `IncidentRunner` and the store additions**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/engine -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add incident runner with persistence, restore and gap handling"
```

### Task 14: Detection runner, alert matching and entity normalization

**Files:**
- Create: `src/siemsim/detections/{__init__,rules,runner}.py`, `src/siemsim/grading/{__init__,normalize,matching,attack_ids}.py`, `src/siemsim/grading/data/attack_techniques.csv`; append the tables `alerts` and `rule_runs` to `db.py`
- Test: `tests/detections/test_rules.py`, `tests/detections/test_runner.py`, `tests/grading/test_normalize.py`, `tests/grading/test_matching.py`

**Interfaces:**
- Produces:
  - Rules:
    - `Rule(id, name, severity, schedule_minutes, lookback_minutes, mitre: tuple[str, ...], description, entity_fields: tuple[str, ...], spl)`
    - `load_rules(directory: Path) -> tuple[list[Rule], list[str]]` (bad files are reported, never raised)
  - `DetectionRunner(rules_dir: Path, search: SplunkSearch, store: Store, matcher: IncidentMatcher, web_base: str, *, clock=utcnow, lag_seconds=60, max_rows=200)` with `.run_due() -> int` (new alerts)
  - Normalization:
    - `normalize_user(value: str, world: World, client: str) -> str | None` (person id)
    - `normalize_host(value: str, world: World) -> str | None` (host name; accepts FQDN, mixed case and internal IP)
  - `IncidentMatcher(store, world)` with `.match(client: str, entities: Mapping[str, str], first_seen: datetime) -> str | None`
  - ATT&CK list: `TECHNIQUES: dict[str, str]`, `parent(tid: str) -> str`
  - Store:
    - `AlertRecord(id, rule_id, severity, client, title, entities: dict[str, str], first_seen, last_seen, count, spl, earliest, latest, link, status, incident_id, case_id)`
    - methods `upsert_alert(...) -> tuple[int, bool]`, `alerts(status=None, client=None) -> list[AlertRecord]`, `alert(id)`, `set_alert_status(id, status)`, `record_rule_run(rule_id, ok, error, rows)`, `last_rule_runs() -> dict[str, RuleRun]`

Pinned:
- Rule file format: TOML, with keys matching the `Rule` fields.
  - The SPL must output `client`, `first_seen` and `last_seen` (epoch) plus every `entity_fields` column. A missing column is a rule error.
  - Severity is one of `low|medium|high|critical`.
- Deduplication key: `rule.id + client + sorted entity values`. If an alert with that key exists, isn't closed, and its `last_seen` is within 2 × lookback, it's updated. Otherwise a new alert is created.
- Matching: same client; at least one entity normalizes into the truth's users, hosts or external set; and `first_seen` falls in [incident start − 5 min, incident end + 30 min]. The incident with the most overlapping entities wins.
- `attack_techniques.csv` is a curated list of about 120 Enterprise techniques and sub-techniques (id, name), built from `github.com/mitre/cti` with MITRE's attribution line in the header.

- [ ] **Step 1: Write the failing tests**

```python
def test_load_rules_reports_bad_files(tmp_path)        # one valid file + one missing "spl" -> 1 rule, 1 error naming the file
def test_runner_creates_alert_with_link_and_match(store, world)  # FakeSearch rows -> AlertRecord with link == search_link(...),
                                                                 # incident_id from matcher
def test_runner_dedups_repeat_results(store, world)    # same rows twice -> 1 alert, count updated
def test_broken_rule_is_recorded_and_others_run(store, world)  # FakeSearch raises SplunkSearchError for rule A ->
                                                               # rule_runs(A).ok False with Splunk's message; rule B still alerts
def test_rows_capped_at_200(store, world)              # FakeSearch passes max_rows through; runner requests 200
def test_rule_missing_required_column_is_error(store, world)
def test_normalize_user_accepts_common_forms(world)    # "IRONVALE\\jdoe", "jdoe@ironvale.com", "JDoe", " jdoe " -> same id
def test_normalize_host_accepts_fqdn_ip_and_case(world)  # "mfg-fs01.corp.ironvale.com", "MFG-FS01", its IP -> "MFG-FS01"
def test_matcher_respects_client_and_time_window(store, world)
def test_attack_ids_parent()                           # parent("T1110.003") == "T1110"; "T1110" in TECHNIQUES
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/detections tests/grading -v`
Expected: FAIL

- [ ] **Step 3: Implement the rules loader, `DetectionRunner`, normalization, matching and the ATT&CK data**

Also switch `check_family`'s technique check to `TECHNIQUES`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/detections tests/grading tests/engine -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add detection runner, alert matching and entity normalization"
```

### Task 15: Phase-1 detection rules

**Files:**
- Create: `detections/*.toml` (15 files)
- Test: `tests/detections/fixtures.py` (one trigger builder per rule), `tests/detections/test_rule_files.py`, `tests/e2e/test_detection_rules.py`, `tests/e2e/test_alert_rate.py`

**Interfaces:**
- Consumes: actions (Tasks 6–7), `load_rules`, `SplunkSearch`
- Produces: the rule set below. Fixtures follow the signature `FIXTURES[rule_id](ctx, world, t0) -> tuple[list[EventGroup], dict[str, str]]` (events plus the expected entity values).

| id | name | sev | mitre | entity_fields | logic |
|---|---|---|---|---|---|
| win_failed_then_success | Many failed logons followed by a success | high | T1110 | user, dest, src_ip | ≥10 events of 4625 for one account on one host within 30 min, then a 4624 for that account |
| win_password_spray | One source failing logons for many accounts | high | T1110.003 | src_ip, dest | ≥15 distinct accounts with 4625/4771 from one source in 15 min |
| entra_password_spray | Cloud sign-ins failing for many accounts from one address | high | T1110.003 | src_ip | ≥10 distinct users with errorCode 50126 from one IP in 30 min |
| entra_new_country | Sign-in from a country not seen for this user | medium | T1078.004 | user, src_ip | Successful sign-in whose country is absent from that user's prior 7 days, counting only users with ≥ 3 sign-ins in those 7 days (so a fresh start with little history doesn't flag everyone) |
| entra_mfa_denied_then_success | Repeated MFA denials then a success | high | T1621 | user, src_ip | ≥3 events with errorCode 500121 in 30 min, then a success |
| o365_external_forward_rule | Inbox rule sending mail outside the company | high | T1114.003 | user, src_ip | New-InboxRule/Set-InboxRule with ForwardTo/ForwardAsAttachmentTo/RedirectTo outside the client domain, or Set-Mailbox ForwardingSmtpAddress |
| ps_encoded_command | Encoded PowerShell command line | low | T1059.001, T1027 | user, dest | PowerShell process with `-enc`/`-EncodedCommand` (Sysmon 1 or 4688), excluding the RMM agent as parent: a tuning exclusion, visible in the SPL and the description |
| office_child_shell | Office app started a shell or script host | high | T1566.001, T1204.002 | user, dest | Parent WINWORD/EXCEL/POWERPNT/OUTLOOK starting powershell/cmd/wscript/cscript/mshta/rundll32/regsvr32 |
| win_service_installed | New service installed | low | T1543.003 | dest, user | 4697 |
| win_admin_group_add | Account added to an administrators group | medium | T1098 | user, dest | 4728/4732/4756 into Administrators, Domain Admins or Enterprise Admins |
| win_log_cleared | Security log cleared | high | T1070.001 | user, dest | 1102 |
| lsass_access | Suspicious access to LSASS memory | critical | T1003.001 | dest, user | Sysmon 10, TargetImage lsass.exe, GrantedAccess in (0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff), SourceImage not on a short known-good list |
| rdp_from_internet | Remote Desktop logon from an internet address | medium | T1133, T1021.001 | user, dest, src_ip | 4624 LogonType 10 with a non-private IpAddress |
| fw_rare_destination | Many connections from one host to a rare destination | medium | T1071.001 | src, dest | Destination contacted by exactly 1 internal host in 24 h, with ≥30 sessions in 60 min |
| fw_port_scan | One source denied on many ports | low | T1046 | src | ≥50 distinct dstport values denied for one source in 10 min |

Every rule uses `schedule_minutes = 5`, and `lookback_minutes` = its logic window + 5. Descriptions explain in plain language what the rule looks for and how it commonly misfires.

- [ ] **Step 1: Write the failing tests**

```python
def test_all_rule_files_load(): rules, errors = load_rules(Path("detections")); assert errors == [] and len(rules) == 15
def test_every_rule_has_a_fixture(): assert {r.id for r in rules} == set(FIXTURES)
@pytest.mark.splunk
@pytest.mark.parametrize("rule_id", sorted(FIXTURES))
def test_rule_fires_on_its_fixture(rule_id, hec, search, world)  # send the fixture at a fresh t0; run the rule's SPL over
                                                                 # [t0 - 1 h, t0 + 1 h]; some row matches every expected entity
@pytest.mark.calibration
def test_baseline_alert_rate(hec, search, tmp_path, world, tz)
    # Simulate a first start on the most recent past Thursday: 24 h of backfill ending 09:00 Chicago, through the
    # real governor, then live ticks to 11:00. Run DetectionRunner with a fake clock every 5 min over 09:00-11:00.
    # Expect 2 <= alerts <= 8: lookalikes alone give about 1-4 an hour, and incidents add the rest of spec 7.5's 4-6.
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/detections/test_rule_files.py -v`
Expected: FAIL (no rules yet)

- [ ] **Step 3: Write the 15 rule files and their fixtures**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/detections -v && pytest -m splunk tests/e2e/test_detection_rules.py -v && pytest -m calibration tests/e2e/test_alert_rate.py -v`
Expected: PASS. All 15 rules fire and the alert rate lands in range. If the rate is off, tune rule thresholds or Task 9's lookalike rates, never the test's range.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add 15 phase-1 detection rules with trigger fixtures"
```

### Tasks 16–18: The three phase-1 attack families

Each family is one task with the same shape. The content stays inside `src/siemsim/scenarios/<family_id>/` (answer key).

| Task | family_id | Family (spec §7.4) | Eligible clients |
|---|---|---|---|
| 16 | `identity_m365` | Identity attack on Microsoft 365 | all four |
| 17 | `exposed_service` | Brute force against an exposed service, then persistence | hosts with role `internet_exposed` |
| 18 | `phish_endpoint` | Phishing that leads to a compromised computer and spreads within the client | clients with ≥ 2 logging workstations |

**Files (per family):**
- Create: `src/siemsim/scenarios/<family_id>/{__init__.py, family.py, brief.md}`, `src/siemsim/scenarios/tests/test_<family_id>.py`
- Modify: `src/siemsim/scenarios/__init__.py` (register the family)
- Test:
  - `tests/engine/test_family_contract.py`: Task 16 adds `test_builtin_family_contract`.
  - `tests/e2e/test_families_e2e.py`: Task 16 creates it.
  - Both are parametrized over `load_builtin_families()`, so Tasks 17–18 only make them pass.

**Interfaces:**
- Consumes: `Family`, `PlannedStage`, `StageContext`, `attacker_ip`/`lookalike_domain`/`fake_sha256`/`attacker_intel`, every action, and the Task 15 rules
- Produces: one registered `Family` with `tiers = frozenset({1, 2})`

Requirements (from the spec):
- Randomize the client (among eligible clients), the victims, the stage gaps, the indicators, and a technique variant at ≥ 2 stages.
- Tier 1 is a single stage.
- Stages fit between `start` and `latest_end`, with gaps compressed when that window is short.
- Write ≥ 1 twin (`twin=True`) that trips the same detections.
- Truth needs a plain-language explanation, ≥ 2 ideal response steps and 3 progressive hints.
- No dependency on approvals or response actions.

- [ ] **Step 1: Write `brief.md`** covering stages and variants, randomization axes, twin(s), techniques, key events and the detections expected to fire.

- [ ] **Step 2: Write the failing tests**

Write the family-specific tests in `src/siemsim/scenarios/tests/test_<family_id>.py`, derived from the brief. In Task 16 only, also add:

```python
# tests/engine/test_family_contract.py
@pytest.mark.parametrize("family", load_builtin_families(), ids=lambda f: f.family_id)
def test_builtin_family_contract(family, world): assert check_family(family, world) == []

# tests/e2e/test_families_e2e.py
@pytest.mark.splunk
@pytest.mark.parametrize("family", load_builtin_families(), ids=lambda f: f.family_id)
def test_family_and_twin_trip_shared_detections(family, hec, search, store, world, tz):
    # plan real and twin incidents at tier 2 (fresh t0), run every stage, send, run all rules over the window,
    # matcher links >= 1 alert to each incident, and the rule-id sets of the two incidents intersect
```

- [ ] **Step 3: Run them to verify they fail**

Run: `pytest tests/engine/test_family_contract.py src/siemsim/scenarios/tests -v`
Expected: FAIL (family not registered)

- [ ] **Step 4: Implement the family in `family.py` and register it**

- [ ] **Step 5: Run the tests to verify they pass**

Run: `pytest tests/engine src/siemsim/scenarios/tests -v && pytest -m splunk tests/e2e/test_families_e2e.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "Add <family_id> family"
```

### Task 19: Console skeleton, Alerts and Detections pages

**Files:**
- Create: `src/siemsim/console/{__init__,app}.py`, `src/siemsim/console/routes/{alerts,detections}.py`, `src/siemsim/console/templates/{base,alerts,alert,detections,rule}.html`, `src/siemsim/console/static/{style.css,htmx.min.js,app.js}`
- Modify: `src/siemsim/cli.py` (add `serve`)
- Test: `tests/console/conftest.py` (fixtures `app`, `client`, `store` and `fake_search`: an app with a temp store, a `FakeSearch` and `start_background=False`), `tests/console/test_alerts.py`, `tests/console/test_detections_page.py`

**Interfaces:**
- Consumes: `Settings`, `load_settings`, `world_seed`, `world_epoch` and `apply_storage_cap` (Task 11b); `Store`, `DetectionRunner`, `GeneratorLoop`, `IncidentRunner`, `load_rules`
- Produces:
  - `create_app(settings: Settings, *, store: Store | None = None, search=None, sink=None, start_background: bool = True) -> FastAPI`
    - On startup it builds the world from `world_seed(store, settings)` and `world_epoch(store)`, calls `apply_storage_cap` and `IntelStore.seed_world()` once Splunk answers, calls `IncidentRunner.restore()`, then starts the background threads.
    - The background threads are the generator loop, the detection runner (checks every 60 s), and a 15-second checker for Splunk readiness and shift end.
    - `app.state.splunk_ready: bool`
  - `siemsim serve` (uvicorn on `0.0.0.0:8080`)

Pinned UI:
- Nav: Alerts · Cases · Intel · Detections · Shift.
- The alerts table follows the spec §7.10 sketch: SEV, TIME (world zone), CLIENT (display name), ALERT, STATUS.
- htmx is vendored from npm `htmx.org@2`.

- [ ] **Step 1: Write the failing tests**

```python
def test_root_redirects_to_alerts(client)
def test_alerts_list_newest_first(client, store)
def test_alert_detail_has_open_in_splunk_link(client, store)  # <a href=...> equals the alert's stored link
def test_close_alert_as_false_positive(client, store)         # POST -> status "closed_fp"
def test_alerts_page_shows_splunk_starting_banner(client, app)  # app.state.splunk_ready = False -> "Splunk is starting"
def test_detections_page_lists_rules(client)
def test_detections_page_shows_rule_error(client, store)      # rule_runs error text visible next to the rule
def test_rule_page_shows_spl(client)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/console -v`
Expected: FAIL

- [ ] **Step 3: Implement the app factory, background threads, routes, templates and `serve`**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/console -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add console with Alerts and Detections pages"
```

### Task 20: Cases

**Files:**
- Create: `src/siemsim/console/routes/cases.py`, `src/siemsim/console/templates/{cases,case}.html`; append the tables `cases`, `case_scope`, `case_techniques` and `case_pins` to `db.py`
- Test: `tests/console/test_cases.py`

**Interfaces:**
- Produces:
  - Store:
    - `CaseRecord(id, title, shift_id, created_at, closed_at, verdict, initial_access, how_far, notes, hints_used, alert_ids, scope_users, scope_hosts, techniques, pins)`
    - methods `create_case(title, alert_ids, shift_id) -> int`, `case(id) -> CaseRecord`, `cases() -> list[CaseRecord]`, `update_case(id, **fields)`, `add_scope(id, kind, value)`, `add_technique(id, tid)`, `add_pin(id, url, note)`, `link_alert(id, alert_id)`, `close_case(id, verdict, initial_access, how_far, at)`
  - Routes:
    - `POST /cases` (form `alert_ids`)
    - `GET /cases`, `GET /cases/{id}`
    - `POST /cases/{id}/{notes|scope|technique|pin|link-alert}`
    - `POST /cases/{id}/close` → 303 to `/cases/{id}/debrief`

Pinned:
- Verdicts: `true_positive`, `benign_true_positive`, `false_positive`.
- `how_far` is one of `none|initial_access|execution|persistence|lateral_movement|objectives`.
- Scope entries are free text, stored as typed.
- The technique picker lists `TECHNIQUES` as `"<id> <name>"`.

- [ ] **Step 1: Write the failing tests**

```python
def test_create_case_from_alerts_links_them(client, store)  # alerts move to "triaged" and point at the case
def test_add_scope_techniques_notes_pins(client, store)
def test_link_additional_alert(client, store)
def test_close_case_requires_verdict(client, store)       # 400 and the form shows "Pick a verdict"
def test_close_case_redirects_to_debrief(client, store)
def test_technique_picker_lists_attack_ids(client, store) # page contains "T1110 Brute Force"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/console/test_cases.py -v`
Expected: FAIL

- [ ] **Step 3: Implement the case store methods, routes and templates**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/console -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add case management"
```

### Task 21: Grading, case debrief and hints

**Files:**
- Create: `src/siemsim/grading/grade.py`, `src/siemsim/console/templates/debrief.html`; add the debrief and hint routes to `routes/cases.py`; append the `grades` table to `db.py`
- Test: `tests/grading/test_grade.py`, `tests/console/test_debrief.py`

**Interfaces:**
- Consumes: `CaseRecord`, `IncidentRecord`, `AlertRecord`, `normalize_user`/`normalize_host`, `parent`
- Produces:
  - `CaseGrade(incident_ids, verdict_correct, verdict_points, scope_points, hosts_found, hosts_total, users_found, users_total, technique_points, initial_access_points, speed_points, stages_run_at_case, stages_total, hint_penalty, total)`
  - `grade_case(case: CaseRecord, incidents: Sequence[IncidentRecord], alerts: Sequence[AlertRecord], world: World) -> CaseGrade`
  - Store methods `save_grade(case_id: int, grade: CaseGrade)` and `grade(case_id: int) -> CaseGrade | None`
  - Routes `GET /cases/{id}/debrief` and `POST /cases/{id}/hint`. Each key event's link is `search_link(settings.splunk.web_url, spl, at − 5 min, at + 5 min)`.

Pinned scoring (my call; 100 points total):
- **Verdict, 40.** A malicious incident needs `true_positive`. Benign or no incident accepts `benign_true_positive` or `false_positive`.
- Only stages that ran count: scope, techniques and the debrief's timeline come from stages with status `ran`.
- **Scope, 25:** round(25 × found ÷ total) over the ran stages' hosts plus users, compared through normalization. Extra entries don't subtract.
- **Techniques, 15:** round(15 × matched ÷ truth techniques), matching on `parent`.
- **Initial access, 10:** the parent technique must match.
- **Speed, 10, measured against the attack's progress** (spec §7.9):
  - Multi-stage: 10 × (n − k) ÷ (n − 1), rounded. n is the number of stages that ran by shift end; k is the number that had run when the case was created.
  - Single-stage: minutes from the incident's earliest linked alert to case creation. ≤ 15 min scores 10, ≥ 60 scores 0, linear in between.
  - An incident with no alert scores 10.
  - The debrief shows "case opened after stage k of n".
- Benign or no-incident cases with a correct verdict get full marks on scope, techniques and initial access.
- **Hints:** −5 each. The total is clamped to 0–100.
- The case's incidents are the union of its linked alerts' `incident_id`s.
- Hints are only offered when the case's shift is tier 1.
- Unnecessary response actions join the grade in phase 2, along with response actions themselves.

- [ ] **Step 1: Write the failing tests**

```python
def test_true_positive_full_marks(world)        # scope typed as "IRONVALE\\jdoe", "mfg-ws-0042.corp.ironvale.com", "MFG-FS01";
                                                # techniques T1110 and T1078 vs truth T1110.003 and T1078.004;
                                                # alert 10 min before case -> total == 100
def test_missing_host_reduces_scope(world)      # 2 of 3 entities -> scope_points == 17
def test_false_positive_without_incident_is_correct(world)  # total == 100
def test_twin_accepts_benign_or_false_positive(world)
def test_malicious_marked_false_positive_scores_low(world)  # verdict_points == 0; total <= 50
def test_hint_penalty(world)                    # 2 hints -> hint_penalty == 10
def test_speed_points_linear_single_stage(world)  # 37.5 min -> 5
def test_speed_by_attack_progress(world)        # 4 stages ran by shift end; case created after stage 2 -> speed_points == 7
def test_grade_counts_only_ran_stages(world)    # last stage skipped: its host isn't counted in hosts_total
def test_case_found_by_hunting_gets_full_speed(world)
def test_debrief_shows_timeline_with_splunk_links(client, store)  # each key event's SPL as a search_link anchor
def test_debrief_shows_missed_hosts(client, store)
def test_hint_reveals_next_and_counts(client, store)  # tier-1 shift: 1st POST shows hint 1, hints_used == 1;
                                                      # tier 2: no hint button
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/grading/test_grade.py tests/console/test_debrief.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `grade_case`, the debrief page and hints**

The debrief also shows the truth's explanation, its techniques with names, and the ideal response.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/grading tests/console -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add grading, case debrief and hints"
```

### Task 22: Shifts, the world time zone and the shift debrief

**Files:**
- Create: `src/siemsim/console/routes/shift.py`, `src/siemsim/console/templates/{shift,shift_debrief}.html`; modify `src/siemsim/splunk/admin.py` (add `set_user_timezone`), `base.html` (shift timer) and `static/app.js` (capture the browser's time zone)
- Test: `tests/console/test_shift.py`, `tests/splunk/test_admin.py` (extend)

**Interfaces:**
- Consumes: `plan_shift`, `load_builtin_families`, `IncidentRunner.activate`/`.end_shift`, `Store` shift methods
- Produces:
  - Routes: `GET /shift`, `POST /shift/start` (`length_min`, `tier`), `POST /shift/end`, `GET /shift/{id}/debrief`, `POST /settings/timezone` (`tz`, `explicit: bool`)
  - `set_user_timezone(search: SplunkSearch, tz: str, user: str = "admin") -> None`:
    - POSTs `tz` to `/services/authentication/users/admin`
    - if Splunk Free refuses that, POSTs `tz` to `/servicesNS/admin/user-prefs/data/user-prefs/general` instead
    - check which one works against the running Splunk, and pin it in the test

Rules:
- One active shift at a time. Starting a shift plans incidents and activates them.
- The env var `SIEMSIM_TEST_FIRST_INCIDENT_SECONDS` sets `first_offset`. It's for tests only and is documented as such.
- The shift ends at `planned_end`, checked by the background checker, or on the button. Ending calls `end_shift`.
- The shift debrief lists every incident that ran at least one stage: "missed" (no case linked through its alerts, or its alerts were closed as false positives) or the linked case's grade. Each row shows the truth title and timeline.
- Time zone:
  - The browser's zone is stored only when none is set yet, unless `explicit=true` (the selector on the Shift page).
  - Every change calls `set_user_timezone`.
  - All console times render in the world zone.

- [ ] **Step 1: Write the failing tests**

```python
def test_start_shift_plans_and_activates(client, store)    # length 60, tier 1 -> active shift; incidents == plan_shift count
def test_cannot_start_second_shift(client, store)          # 409, and the page says a shift is running
def test_end_shift_marks_ended_and_skips_pending(client, store)
def test_shift_auto_ends_after_planned_end(app, store)     # advance the fake clock; checker ends it
def test_shift_debrief_lists_missed_incidents(client, store)
def test_timezone_captured_once(client, store)             # first POST stores it; a second non-explicit POST is ignored
def test_explicit_timezone_change_syncs_splunk(client, store, fake_search)  # fake records set_user_timezone("Pacific/Honolulu")
def test_set_user_timezone_posts_tz()                      # MockTransport: tz=Pacific/Honolulu POSTed to the pinned endpoint
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/console/test_shift.py tests/splunk/test_admin.py -v`
Expected: FAIL

- [ ] **Step 3: Implement shift routes, the checker, time zone handling and `set_user_timezone`**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/console tests/splunk -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add shifts, world time zone and shift debrief"
```

### Task 23: Intel lookups

**Files:**
- Create: `src/siemsim/intel/{__init__,store}.py`, `src/siemsim/console/routes/intel.py`, `src/siemsim/console/templates/intel.html`
- Test: `tests/intel/test_store.py`, `tests/console/test_intel_page.py`

**Interfaces:**
- Consumes: `Store.intel_get`/`intel_put`, `World`, `WELL_KNOWN`
- Produces:
  - `IntelStore(store, world)` with `.seed_world()` (idempotent; `create_app` calls it at startup) and `.lookup(q: str) -> IntelEntry`. An unknown indicator returns verdict `unknown` with summary "No data".
  - Route `GET /intel?q=`

Pinned (my call):
- `WELL_KNOWN` destinations are clean, labeled with their owner.
- Client egress IPs read "Office internet connection of <client name>".
- Staff home IPs read "residential ISP, no reports", except 5% that show "a few low-confidence reports, over a year old".
- Hashes of common software are clean, signed and prevalent.
- Incident indicators come from each plan's `intel` list (already 60% known, 40% unknown).
- Lookups strip whitespace and ignore case.

- [ ] **Step 1: Write the failing tests**

```python
def test_well_known_service_clean(store, world)       # "8.8.8.8" -> clean; summary mentions Google
def test_client_egress_ip(store, world)               # mentions the client's name
def test_unknown_indicator_no_data(store, world)
def test_incident_iocs_follow_noise_policy(store, world)   # 200 planned incidents' IPs: known share in [0.5, 0.7]
def test_some_home_ips_have_old_reports(store, world) # share in [0.03, 0.07]
def test_lookup_normalizes(store, world)              # " ABCDEF... " finds the lowercase hash
def test_intel_page_renders_result(client, store)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/intel tests/console/test_intel_page.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `IntelStore` and the page**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/intel tests/console -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Add Intel lookups"
```

### Task 24: Console in the container, final README and full-stack smoke test

**Files:**
- Modify: `Dockerfile` (`CMD ["siemsim", "serve"]`), `docker-compose.yml` (`sim` publishes `127.0.0.1:8080:8080`), `README.md`, `settings.toml`
- Test: `tests/test_packaging.py` (extend), `tests/e2e/test_stack_smoke.py`

**Interfaces:**
- Consumes: everything

The final README sections:
1. What this is
2. Requirements
3. Start: `docker compose up -d`, then open `http://localhost:8080`
4. WSL memory
5. Settings
6. Start over with a new world: `docker compose down -v`, then `docker compose up -d`. To wipe only Splunk's data and keep the world and your cases: `docker compose down`, then `docker volume rm siemsim_splunk-var`, then `docker compose up -d`.
7. "Stay out of `src/siemsim/scenarios/`: it's the answer key"
8. Writing your own detection rules
9. Phase 2 and 3 roadmap

- [ ] **Step 1: Write the failing tests**

```python
def test_console_port_published_on_localhost()  # sim publishes 8080 on 127.0.0.1
def test_readme_covers_essentials()       # contains "src/siemsim/scenarios", "docker compose up -d",
                                          # "docker compose down -v", ".wslconfig", "http://localhost:8080"
@pytest.mark.splunk
def test_stack_smoke()                    # `docker compose up -d --build` with SIEMSIM_TEST_FIRST_INCIDENT_SECONDS=60;
                                          # /healthz 200; POST /shift/start tier=1 length=60; within 10 min >= 1 alert
                                          # has a non-null incident_id; leak check: `search index=* (<every incident id>
                                          # OR <every family id> OR twin OR scenario)` over all time returns 0
```

- [ ] **Step 2: Run them to verify they fail**

Run: `pytest tests/test_packaging.py -v`
Expected: the new tests FAIL

- [ ] **Step 3: Switch the container to `serve`, publish the console port, and finish the README and settings**

- [ ] **Step 4: Run the full suite**

Run: `pytest -v && pytest -m splunk -v`
Expected: PASS, including `test_stack_smoke`

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "Serve the console from the container; final README and smoke test"
```
