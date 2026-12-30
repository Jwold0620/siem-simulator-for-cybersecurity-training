"""People's working days as the logs see them: logons, apps, browsing, files, sign-ins and the odd mistake.

Everything here is a pure function of time. Each person's day is planned once (rhythm.day_plan, then the moments
below), and the random things people do at their desks are planned per five-minute slice of the clock, all from
seeds. A window renders exactly the events that fall inside it, however the generator cuts time: a session that
opens in one ten-second tick and closes minutes later logs its Sysmon events in the first tick and its firewall
line in the last, each numbered there. Desk activity comes from Poisson draws per slice, scaled by the workday
curve and by how many people are at their desks.
"""
from __future__ import annotations

import copy
import ipaddress
import math
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from functools import partial
from operator import itemgetter
from random import Random

from siemsim.actions.admin import password_reset
from siemsim.actions.cloud import EDGE_USER_AGENT, cloud_signin, m365_operation
from siemsim.actions.context import ActionContext, ProcInfo, group, stable
from siemsim.actions.logon import account_lockout, failed_logon, interactive_logon, logoff, network_logon
from siemsim.actions.network import (SESSION_COUNTER, outbound_session, resolve, sysmon_logs_connection,
                                     sysmon_logs_query, web_filter_hit)
from siemsim.actions.process import process_start
from siemsim.activity.rhythm import DayPlan, curve_integral, day_plan
from siemsim.formats.event import EventGroup
from siemsim.formats.records import RecordCounter, renumber
from siemsim.timeutil import GRID_SECONDS, TimeWindow
from siemsim.world.addresses import WELL_KNOWN, external_ip, geolocate
from siemsim.world.model import Client, Host, Person, World

# --- programs ------------------------------------------------------------------------------------------------
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
_OFFICE = r"C:\Program Files\Microsoft Office\root\Office16"
OUTLOOK, WORD, EXCEL, POWERPOINT = (rf"{_OFFICE}\{name}" for name in ("OUTLOOK.EXE", "WINWORD.EXE", "EXCEL.EXE",
                                                                       "POWERPNT.EXE"))
TEAMS = r"C:\Program Files\WindowsApps\MSTeams_24335.206.3315.3057_x64__8wekyb3d8bbwe\ms-teams.exe"
ONEDRIVE = r"C:\Program Files\Microsoft OneDrive\OneDrive.exe"
ACROBAT = r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe"
LOB_APPS = {"dental": r"C:\Program Files (x86)\Chairside\Chairside.exe",
            "law": r"C:\Program Files\CaseLedger\CaseLedger.exe",
            "nonprofit": r"C:\Program Files (x86)\DonorTrack\DonorTrack.exe",
            "mfg": r"C:\Program Files\Forgeline\ERP Client\ForgelineClient.exe"}
LOB_SHARE = {"dental": 100, "law": 100, "nonprofit": 70, "mfg": 60}  # percent of office staff who use it
CHROME_SHARE = 30                                                     # percent who browse with Chrome
EXTENSIONS = {WORD: "docx", EXCEL: "xlsx", POWERPOINT: "pptx", ACROBAT: "pdf"}
SCAN_ACCOUNT = "svc_print"  # copiers scan to folders as the print fleet's account

# --- user agents as Entra ID records them ----------------------------------------------------------------------
WINDOWS_SIGNIN_UA = "Windows-AzureAD-Authentication-Provider/1.0"
OUTLOOK_UA = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)"
TEAMS_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 "
            "Safari/537.36 Edg/130.0.0.0 Teams/24335.206.3315.3057")
TEAMS_MOBILE_UA = "Teams/1.0 (iPhone; iOS 18.2; Scale/3.00)"
ONEDRIVE_UA = "Microsoft SkyDriveSync 24.226.1110.0004 ship; Windows NT 10.0 (22631)"
HOME_BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                   "Version/18.2 Safari/605.1.15")
DESKTOP = "Mobile Apps and Desktop clients"
MFA = "Mobile app notification"

# --- where people go -------------------------------------------------------------------------------------------
COMMON_SITES = ("www.google.com", "docs.google.com", "www.linkedin.com", "www.weather.com", "www.cnn.com",
                "www.nytimes.com", "www.amazon.com", "www.usps.com", "www.ups.com", "www.fedex.com",
                "www.wikipedia.org", "www.youtube.com", "www.reddit.com", "www.espn.com", "www.chase.com",
                "www.wellsfargo.com", "www.irs.gov", "www.adp.com", "www.indeed.com", "zoom.us", "www.dropbox.com",
                "www.bing.com")
CLIENT_SITES = {
    "dental": ("www.deltadental.com", "www.ada.org", "www.henryschein.com", "www.pattersondental.com"),
    "law": ("www.westlaw.com", "www.lexisnexis.com", "pacer.uscourts.gov", "www.americanbar.org"),
    "nonprofit": ("www.guidestar.org", "www.grants.gov", "mailchimp.com", "www.eventbrite.com", "www.canva.com"),
    "mfg": ("www.grainger.com", "www.mcmaster.com", "www.fastenal.com", "www.uline.com", "www.thomasnet.com"),
}
# What a page pulls in from elsewhere as it loads: tag managers, analytics, fonts, script and ad CDNs.
THIRD_PARTY = ("www.googletagmanager.com", "www.google-analytics.com", "fonts.googleapis.com", "fonts.gstatic.com",
               "ajax.googleapis.com", "maps.googleapis.com", "securepubads.g.doubleclick.net", "cdn.jsdelivr.net",
               "cdnjs.cloudflare.com", "static.cloudflareinsights.com", "connect.facebook.net", "cdn.cookielaw.org",
               "js.hs-scripts.com", "static.hotjar.com", "use.typekit.net", "cdn.segment.com", "assets.adobedtm.com")
THIRD_PARTY_MAX = 4
GOOGLE = ("www.google.com", "docs.google.com", "www.youtube.com", "www.googletagmanager.com",
          "www.google-analytics.com", "fonts.googleapis.com", "fonts.gstatic.com", "ajax.googleapis.com",
          "maps.googleapis.com", "securepubads.g.doubleclick.net")
SITE_ADDRESSES = {**dict.fromkeys(GOOGLE, "google_web"), "zoom.us": "zoom", "www.dropbox.com": "dropbox"}
MICROSOFT_APPS = (("teams", "microsoft_teams"), ("outlook", "microsoft_exchange_online"),
                  ("onedrive", "microsoft_sharepoint"))
# Web filter blocks: (url, FortiGuard category, weight). The domains are made up.
BLOCKED = (("http://arcadeplanet-games.com/play", "Games", 3), ("https://lucky7-casino-online.com/", "Gambling", 2),
           ("https://free-movie-stream-hd.top/watch", "Streaming Media and Download", 3),
           ("https://unblock-proxy-free.net/", "Proxy Avoidance", 1),
           ("http://update-flashplayer-now.info/install", "Malicious Websites", 1),
           ("https://torrent-search-index.org/", "Peer-to-peer File Sharing", 1),
           ("https://k3v9q2-cdn.top/", "Newly Observed Domain", 2))
DOCUMENTS = {
    "dental": ("Patient Schedule", "Insurance Claims", "Treatment Plan", "Supply Order", "Payroll Hours"),
    "law": ("Engagement Letter", "Motion to Dismiss", "Discovery Requests", "Billing Summary", "Case Notes",
            "Settlement Agreement"),
    "nonprofit": ("Donor List", "Grant Report", "Volunteer Schedule", "Event Budget", "Newsletter Draft"),
    "mfg": ("Production Schedule", "Purchase Order", "Quality Report", "Inventory Count", "Work Instructions",
            "Customer Quote", "Shipping Manifest"),
}
FILE_OPERATIONS = {"FileAccessed": 50, "FileModified": 25, "FileUploaded": 15, "FileDownloaded": 10}

# --- how often ---------------------------------------------------------------------------------------------------
# Random actions per person per hour at full workday weight, for people at their desks on site ("web" is a page
# visit: the page and what it pulls in) ...
OFFICE_RATES = {"web": 24.0, "microsoft": 10.0, "document": 2.5, "files": 1.5, "share": 1.0, "token": 0.5,
                "block": 0.06, "scan": 0.06}
# ... and for people working away from the client's network (remote, travelling, or with no computer there).
AWAY_RATES = {"files": 1.0, "token": 0.6}
DNS_SHARE = 0.3                 # sessions that start with a DNS lookup (the rest hit the cache)
EVENING_CHANCE = {"executive": 0.35, "manager": 0.25}
EVENING_DEFAULT = 0.06          # chance an office worker checks mail from home that evening
EVENING_END = time(22, 30)
KIOSK_CHANCE = 0.55             # shop-floor workers who sign in to a shop-floor PC during a shift
PHONE_CHANCE = 0.4              # shop-floor workers who open Teams on their phone
LOCKOUT_THRESHOLD = 5
SLICE = timedelta(minutes=5)
SETTLE = timedelta(minutes=10)  # from logon until the morning's apps are open
GROUP_SPAN = 2.1                # seconds a group of near-simultaneous events (ActionContext.times) fits in
LONGEST_SESSION = 600           # seconds; Teams and Outlook keep connections open longest
REACH = timedelta(seconds=LONGEST_SESSION + 60)  # how far from its slice a planned session's events can fall


# --- planned moments ------------------------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Step:
    at: datetime
    kind: str
    detail: tuple = ()


@dataclass(frozen=True, eq=False)
class Workday:
    """One person's day at work as planned: how they work, where from, and the moments that leave logs."""
    person: Person
    day: date
    plan: DayPlan
    mode: str                     # office, remote, travel, floor or cloud
    host: Host | None             # their workstation, in the office
    server: Host | None           # the file server they use
    ip: str                       # the public address their cloud activity comes from
    steps: tuple[Step, ...]
    desk_from: datetime | None    # from when they act at random, until they leave (lunch aside)
    apps: Mapping[str, ProcInfo] = field(default_factory=dict)

    @property
    def first(self) -> datetime:
        return self.steps[0].at if self.steps else self.plan.arrive

    @property
    def last(self) -> datetime:
        return max(self.steps[-1].at, self.plan.leave) if self.steps else self.plan.leave

    def at_desk(self, moment: datetime) -> bool:
        return self.desk_from is not None and self.desk_from <= moment and self.plan.at_work(moment)


def _on_grid(moment: datetime) -> datetime:
    """Move a moment earlier, if need be, so a group of events starting there ends before the next 10-second grid
    line: a window cut on the grid then never splits the group."""
    offset = moment.timestamp() % GRID_SECONDS
    limit = GRID_SECONDS - GROUP_SPAN
    return moment - timedelta(seconds=offset - limit) if offset > limit else moment


def office_country(client: Client) -> str:
    located = geolocate(client.egress_ip)
    return located[0] if located else "US"


def kiosks(client: Client) -> tuple[Host, ...]:
    """Shared shop-floor PCs, used by people without a workstation of their own."""
    return tuple(h for h in client.hosts if "shopfloor" in h.roles)


def printers(client: Client) -> tuple[Host, ...]:
    """The client's network copiers: free addresses near the top of its subnet. They log nothing themselves."""
    network = ipaddress.ip_network(client.subnet)
    used = {h.ip for h in client.hosts}
    count = max(2, sum(1 for p in client.people if p.workstation) // 30 + 1)
    found, candidate = [], int(network.broadcast_address) - 10
    while len(found) < count:
        address = str(ipaddress.ip_address(candidate))
        candidate -= 1
        if address not in used:
            found.append(address)
    domain = client.ad_fqdn or client.domain
    return tuple(Host(name=f"{client.prefix}PRN{i:02d}", client=client.key, kind="printer", os="Printer firmware",
                      ip=address, fqdn=f"{client.prefix.lower()}prn{i:02d}.{domain}", roles=("printer",),
                      logs_endpoint=False, primary_user=None)
                 for i, address in enumerate(found, start=1))


def printer_ips(client: Client) -> list[str]:
    return [p.ip for p in printers(client)]


def _mode(client: Client, person: Person, plan: DayPlan, country: str) -> str:
    if person.workstation:
        if plan.travel_country:
            return "travel"
        return "office" if person.home_country == country else "remote"
    return "floor" if kiosks(client) else "cloud"


def _trip_address(seed: int, person: Person, day: date, country: str) -> str:
    year, week, _ = day.isocalendar()
    return external_ip(Random(f"{seed}:{person.id}:trip:{year}-W{week}:address"), country=country,
                       kind="residential")


def _file_server(seed: int, client: Client, person: Person) -> Host | None:
    servers = [h for h in client.hosts if "file" in h.roles]
    return servers[stable(seed, person.id, "share") % len(servers)] if servers else None


def lockout_victim(seed: int, client: Client, day: date, tz) -> Person | None:
    """The person whose mistyped passwords lock their account that day: one a day at a client with Active
    Directory, chosen among people at their desks on site. None elsewhere."""
    if not client.ad_domain:
        return None
    country = office_country(client)
    present = [p for p in client.people if p.workstation and (plan := day_plan(seed, p, day, tz)).arrive
               and _mode(client, p, plan, country) == "office"]
    return Random(f"{seed}:{client.key}:lockout:{day}").choice(present) if present else None


def _helpdesk(ctx: ActionContext, client: Client, day: date) -> tuple[str, str] | None:
    """Who resets the locked account, and on which domain controller."""
    admins = [p for p in client.people if p.role == "it_admin"]
    dcs = ctx.domain_controllers(client)
    if not admins or not dcs:
        return None
    rng = Random(f"{ctx.world.seed}:{client.key}:helpdesk:{day}")
    return rng.choice(admins).sam, rng.choice(dcs).name


def _browser_command(browser: str) -> str:
    return f'"{browser}" --profile-directory=Default' if browser == EDGE else f'"{browser}"'


def _local(day: date, moment: time, tz) -> datetime:
    return datetime.combine(day, moment, tzinfo=tz).astimezone(timezone.utc)


def _free_moment(rng: Random, plan: DayPlan, margin: timedelta = timedelta(minutes=20)) -> datetime:
    """A random moment while the person is at work, outside lunch and not right before they leave."""
    span = (plan.leave - margin - plan.arrive).total_seconds()
    moment = plan.arrive + timedelta(seconds=rng.uniform(0, max(span, 60)))
    if plan.lunch and plan.lunch[0] <= moment < plan.lunch[1]:
        moment = plan.lunch[1] + timedelta(minutes=rng.uniform(1, 10))
    return moment


def _build_workday(ctx: ActionContext, client: Client, person: Person, day: date, plan: DayPlan,
                   reset: tuple[str, str] | None, country: str) -> Workday:
    seed, tz = ctx.world.seed, ctx.tz
    rng = Random(f"{seed}:{person.id}:{day}:moments")
    mode = _mode(client, person, plan, country)
    steps: list[Step] = []
    apps: dict[str, ProcInfo] = {}

    def add(at: datetime, kind: str, *detail: object) -> datetime:
        steps.append(Step(_on_grid(at), kind, detail))
        return steps[-1].at

    host = server = desk_from = None
    ip = client.egress_ip
    if mode == "office":
        host = ctx.world.host(person.workstation)
        server = _file_server(seed, client, person)
        moment = plan.arrive
        if reset:
            for _ in range(LOCKOUT_THRESHOLD - 1):
                add(moment, "fail")
                moment += timedelta(seconds=rng.uniform(5, 14))
            add(moment, "fail_lockout")
            moment += timedelta(seconds=rng.uniform(8, 20))
            add(moment, "locked")
            moment += timedelta(minutes=rng.uniform(4, 25))
            add(moment, "reset", *reset)
            moment += timedelta(minutes=rng.uniform(1, 4))
        else:
            for _ in range(plan.mistypes):
                add(moment, "fail")
                moment += timedelta(seconds=rng.uniform(5, 14))
        logon = add(moment, "logon")
        if not client.ad_domain:  # Entra-joined Windows checks the password with Entra ID
            add(logon + timedelta(seconds=rng.uniform(2.5, 5)), "signin", "Windows Sign In", WINDOWS_SIGNIN_UA,
                DESKTOP, True, None, None)
        user = ctx.windows_user(person)
        root = ctx.procs.session_root(host, user, day)
        browser = CHROME if stable(seed, person.id, "browser") % 100 < CHROME_SHARE else EDGE
        morning = [("onedrive", ONEDRIVE, f'"{ONEDRIVE}" /background', rng.uniform(15, 40),
                    ("OneDrive SyncEngine", ONEDRIVE_UA)),
                   ("teams", TEAMS, f'"{TEAMS}" msteams:system-initiated', rng.uniform(20, 60),
                    ("Microsoft Teams", TEAMS_UA)),
                   ("outlook", OUTLOOK, f'"{OUTLOOK}"', rng.uniform(60, 360), ("Microsoft Office", OUTLOOK_UA)),
                   ("browser", browser, _browser_command(browser), rng.uniform(120, 590), None)]
        lob = LOB_APPS.get(client.key)
        if lob and stable(seed, person.id, "lob") % 100 < LOB_SHARE[client.key]:
            morning.append(("lob", lob, f'"{lob}"', rng.uniform(180, 1500), None))
        for name, image, command, delay, signin in morning:
            at = add(logon + timedelta(seconds=delay), "app", image, command)
            apps[name] = ctx.procs.child(root, host, image, command, user, at)
            if signin:
                add(at + timedelta(seconds=rng.uniform(2.5, 6)), "signin", signin[0], signin[1], DESKTOP, False,
                    None, None)
        if server:
            add(logon + timedelta(seconds=rng.uniform(5, 25)), "share")
        add(plan.leave, "logoff")
        desk_from = logon + SETTLE
        if person.home_country == country and rng.random() < EVENING_CHANCE.get(person.role, EVENING_DEFAULT):
            earliest, latest = plan.leave + timedelta(hours=1), _local(day, EVENING_END, tz)
            for _ in range(rng.randint(1, 2) if latest > earliest else 0):
                add(earliest + (latest - earliest) * rng.random(), "signin", "One Outlook Web", HOME_BROWSER_UA,
                    "Browser", True, MFA, person.home_ip)
    elif mode in ("remote", "travel"):
        ip = person.home_ip if mode == "remote" else _trip_address(seed, person, day, plan.travel_country)
        add(plan.arrive, "signin", "Microsoft Office", OUTLOOK_UA, DESKTOP, True, MFA, None)
        add(plan.arrive + timedelta(seconds=rng.uniform(40, 180)), "signin", "Microsoft Teams", TEAMS_UA, DESKTOP,
            False, None, None)
        desk_from = plan.arrive + timedelta(minutes=5)
    elif mode == "floor":
        floor_pcs = kiosks(client)
        if rng.random() < KIOSK_CHANCE:
            kiosk = floor_pcs[stable(seed, person.id, "kiosk") % len(floor_pcs)]
            image = LOB_APPS.get(client.key, ACROBAT) if rng.random() < 0.7 else ACROBAT
            command = f'"{image}"'
            if image == ACROBAT:
                command += f' "\\\\{client.prefix}FS01\\Production\\Work Instructions\\WI-{rng.randint(1000, 4999)}.pdf"'
            at = add(_free_moment(rng, plan), "kiosk_logon", kiosk.name)
            add(at + timedelta(seconds=rng.uniform(15, 60)), "kiosk_app", kiosk.name, image, command)
            add(at + timedelta(minutes=rng.uniform(3, 15)), "kiosk_logoff", kiosk.name)
        if rng.random() < PHONE_CHANCE:
            for _ in range(rng.randint(1, 2)):
                add(_free_moment(rng, plan), "signin", "Microsoft Teams", TEAMS_MOBILE_UA, DESKTOP, False, None,
                    None)
    else:  # people with no computer at the client: volunteers, technicians on laptops and phones
        add(plan.arrive, "signin", "OfficeHome", EDGE_USER_AGENT, "Browser", True, None, None)
        desk_from = plan.arrive + timedelta(minutes=5)
    steps.sort(key=lambda s: s.at)
    return Workday(person, day, plan, mode, host, server, ip, tuple(steps), desk_from, apps)


class _PerWorld:
    """A small cache of results that depend on one world, kept only while that world is."""

    def __init__(self, size: int):
        self.size = size
        self.slots: dict[int, tuple[weakref.ref, OrderedDict]] = {}

    def get(self, world: World, key: tuple, build: Callable[[], object]):
        slot = self.slots.get(id(world))
        if slot is None or slot[0]() is not world:
            self.slots = {k: v for k, v in self.slots.items() if v[0]() is not None}
            slot = self.slots[id(world)] = (weakref.ref(world), OrderedDict())
        cache = slot[1]
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        value = cache[key] = build()
        while len(cache) > self.size:
            cache.popitem(last=False)
        return value


_DAYS = _PerWorld(24)
_SLICES = _PerWorld(48)


def _build_day(ctx: ActionContext, client: Client, day: date) -> tuple[Workday, ...]:
    seed, tz = ctx.world.seed, ctx.tz
    country = office_country(client)
    victim = lockout_victim(seed, client, day, tz)
    reset = _helpdesk(ctx, client, day) if victim else None
    workdays = []
    for person in client.people:
        plan = day_plan(seed, person, day, tz)
        if plan.arrive is not None:
            locked = reset if victim is not None and person.id == victim.id else None
            workdays.append(_build_workday(ctx, client, person, day, plan, locked, country))
    return tuple(workdays)


def _day_workdays(ctx: ActionContext, client: Client, day: date) -> tuple[Workday, ...]:
    """Everyone's workday at the client on a local day."""
    key = (client.key, day, str(ctx.tz), ctx.procs.seed)
    return _DAYS.get(ctx.world, key, lambda: _build_day(ctx, client, day))


# --- rendering planned moments --------------------------------------------------------------------------------

def _with(ctx: ActionContext, rng: Random, records=None) -> ActionContext:
    """The context with its own random draws (and record numbering), so whatever renders a thing renders it the
    same way in any window."""
    clone = copy.copy(ctx)
    clone.rng = rng
    if records is not None:
        clone.records = records
    return clone


def _joined(first: EventGroup, second: EventGroup) -> EventGroup:
    return group([*first.events, *second.events])


def _signin(ctx: ActionContext, w: Workday, at: datetime, app: str, user_agent: str, client_app: str,
            interactive: bool, mfa: str | None, ip: str | None, success: bool = True) -> EventGroup:
    ip = ip or w.ip
    country, city = geolocate(ip)
    return cloud_signin(ctx, w.person, at, ip, country, city, app=app, success=success, mfa=mfa,
                        interactive=interactive, user_agent=user_agent, client_app=client_app)


def _console_failure(ctx: ActionContext, client: Client, w: Workday, at: datetime, status: str,
                     sub_status: str) -> EventGroup:
    person = w.person
    failure = failed_logon(ctx, ctx.windows_name(person), ctx.windows_domain(person), w.host, at, None, 2, status,
                           sub_status)
    if not client.ad_domain:
        failure = _joined(failure, _signin(ctx, w, at, "Windows Sign In", WINDOWS_SIGNIN_UA, DESKTOP, True, None,
                                           None, success=False))
    return failure


def _share_logon(ctx: ActionContext, client: Client, w: Workday, at: datetime) -> EventGroup:
    person = w.person
    if client.ad_domain:
        return network_logon(ctx, person.sam, client.ad_domain, w.server, at, w.host.ip, w.host.name, "Kerberos")
    return network_logon(ctx, person.sam, w.server.name, w.server, at, w.host.ip, w.host.name, "NTLM")


def _render_step(ctx: ActionContext, client: Client, w: Workday, step: Step) -> EventGroup:
    ctx = _with(ctx, Random(f"{ctx.world.seed}:{w.person.id}:{step.kind}:{step.at.isoformat()}"))
    person, at, detail = w.person, step.at, step.detail
    if step.kind == "fail":
        return _console_failure(ctx, client, w, at, "0xc000006d", "0xc000006a")
    if step.kind == "fail_lockout":
        failure = _console_failure(ctx, client, w, at, "0xc000006d", "0xc000006a")
        after = max(e.time for e in failure.events) + timedelta(milliseconds=5)
        return _joined(failure, account_lockout(ctx, person, after, w.host))
    if step.kind == "locked":
        return _console_failure(ctx, client, w, at, "0xc0000234", "0x0")
    if step.kind == "reset":
        admin, dc = detail
        return password_reset(ctx, admin, client.ad_domain, person.sam, ctx.world.host(dc), at)
    if step.kind == "logon":
        return interactive_logon(ctx, person, w.host, at)
    if step.kind == "logoff":
        return logoff(ctx, person, w.host, at)
    if step.kind == "app":
        image, command = detail
        root = ctx.procs.session_root(w.host, ctx.windows_user(person), w.day)
        return process_start(ctx, w.host, root, image, command, at)[0]
    if step.kind == "signin":
        return _signin(ctx, w, at, *detail)
    if step.kind == "share":
        return _share_logon(ctx, client, w, at)
    kiosk = ctx.world.host(detail[0])
    if step.kind == "kiosk_logon":
        return interactive_logon(ctx, person, kiosk, at)
    if step.kind == "kiosk_app":
        root = ctx.procs.session_root(kiosk, ctx.windows_user(person), w.day)
        return process_start(ctx, kiosk, root, detail[1], detail[2], at)[0]
    if step.kind == "kiosk_logoff":
        return logoff(ctx, person, kiosk, at)
    raise ValueError(f"unknown step {step.kind!r}")


# --- random actions at the desk, planned per slice of the clock --------------------------------------------------

@dataclass(frozen=True, slots=True, eq=False)
class Activity:
    """One random action. `at` is when it happens or, for a session, when the firewall logs its end; `begin` is
    when the session opened (the same as `at` otherwise); `starts` says whether the opening logs anything."""
    kind: str
    workday: Workday
    at: datetime
    begin: datetime
    seed: int
    keep: float              # thinned away when the window's density is at or below this
    detail: tuple = ()
    starts: bool = False


def _web_seconds(rng: Random) -> int:
    roll = rng.random()
    return rng.randint(1, 10) if roll < 0.6 else rng.randint(10, 60) if roll < 0.9 else rng.randint(60, 300)


def _logs_opening(w: Workday, proc: ProcInfo, port: int, dns_name: str | None) -> bool:
    if w.host is None or not w.host.logs_endpoint:
        return False
    return bool(dns_name and sysmon_logs_query(dns_name)) or sysmon_logs_connection(proc.image, port)


def _visit(rng: Random, client: Client, w: Workday, at: datetime) -> Iterator[tuple]:
    """A page visit: the page's own session, ending at `at`, and those for what it pulls in a moment later."""
    page = rng.choice(COMMON_SITES + CLIENT_SITES.get(client.key, ()))
    sites = [page, *rng.sample(THIRD_PARTY, rng.randint(0, THIRD_PARTY_MAX))]
    opened = _on_grid(at - timedelta(seconds=_web_seconds(rng)))
    for site in sites:
        if site == page:
            begin, end = opened, at
        else:
            begin = _on_grid(opened + timedelta(seconds=rng.uniform(0.3, 1.6)))
            end = begin + timedelta(seconds=_web_seconds(rng), milliseconds=rng.randint(0, 999))
        dns = site if rng.random() < DNS_SHARE else None
        yield begin, end, (site, dns), _logs_opening(w, w.apps["browser"], 443, dns)


def _plan_slice(ctx: ActionContext, client: Client, start: datetime) -> tuple[Activity, ...]:
    tz = ctx.tz
    rng = Random(f"{ctx.world.seed}:{client.key}:desk:{start.isoformat()}")
    hours = curve_integral(start, start + SLICE, tz) / 60
    middle = start + SLICE / 2
    local = middle.astimezone(tz).date()
    here = [w for day in (local - timedelta(days=1), local) for w in _day_workdays(ctx, client, day)
            if w.at_desk(middle)]
    office = [w for w in here if w.mode == "office"]
    away = [w for w in here if w.mode != "office"]
    scan_to_folder = bool(client.ad_domain and ctx.person_named(client, SCAN_ACCOUNT))
    planned: list[Activity] = []

    def add(kind: str, w: Workday, at: datetime, begin: datetime, keep: float, detail: tuple = (),
            starts: bool = False) -> None:
        if w.at_desk(begin) and w.at_desk(at):
            planned.append(Activity(kind, w, at, begin, rng.getrandbits(48), keep, detail, starts))

    for rates, people in ((OFFICE_RATES, office), (AWAY_RATES, away)):
        for kind, rate in rates.items():
            pool = _pool(kind, people)
            for _ in range(_poisson(rng, rate * hours * len(pool)) if pool else 0):
                w = rng.choice(pool)
                at, keep = _on_grid(start + SLICE * rng.random()), rng.random()
                if kind == "web":
                    for begin, end, detail, starts in list(_visit(rng, client, w, at)):
                        add(kind, w, end, begin, keep, detail, starts)
                elif kind == "microsoft":
                    app, service = rng.choice(MICROSOFT_APPS)
                    begin = _on_grid(at - timedelta(seconds=rng.randint(5, LONGEST_SESSION)))
                    add(kind, w, at, begin, keep, (app, service), _logs_opening(w, w.apps[app], 443, None))
                elif kind == "scan" and not (scan_to_folder and w.server and rng.random() < 0.5):
                    add(kind, w, at, _on_grid(at - timedelta(seconds=rng.randint(3, 25))), keep, ("mail",))
                else:
                    add(kind, w, at, at, keep, ("folder",) if kind == "scan" else ())
    return tuple(planned)


def _slice_activities(ctx: ActionContext, client: Client, start: datetime) -> tuple[Activity, ...]:
    key = (client.key, start, str(ctx.tz), ctx.procs.seed)
    return _SLICES.get(ctx.world, key, lambda: _plan_slice(ctx, client, start))


def _slice_starts(start: datetime, end: datetime) -> Iterator[datetime]:
    seconds = SLICE.total_seconds()
    moment = datetime.fromtimestamp(start.timestamp() // seconds * seconds, tz=timezone.utc)
    while moment < end:
        yield moment
        moment += SLICE


def _poisson(rng: Random, mean: float) -> int:
    if mean <= 0:
        return 0
    if mean > 40:
        return max(0, round(rng.gauss(mean, math.sqrt(mean))))
    limit, count, product = math.exp(-mean), 0, rng.random()
    while product > limit:
        count += 1
        product *= rng.random()
    return count


def _pool(kind: str, people: list[Workday]) -> list[Workday]:
    if kind == "document":  # only what logs; the rest open documents unseen at the same rate
        return [w for w in people if w.host is not None and w.host.logs_endpoint]
    if kind == "share":
        return [w for w in people if w.server is not None]
    return people


# --- rendering random actions ------------------------------------------------------------------------------------

class _Numbering:
    """Numbers only one part of a session: its opening (Windows records) or its close (the firewall's session
    count). The other part draws from a spare counter and is dropped, to be numbered in its own window."""

    def __init__(self, records: RecordCounter, closing: bool):
        self.records, self.closing, self.spare = records, closing, RecordCounter()

    def next(self, host: str, channel: str) -> int:
        mine = (channel == SESSION_COUNTER) == self.closing
        return (self.records if mine else self.spare).next(host, channel)


def _site_address(ctx: ActionContext, site: str) -> str:
    known = SITE_ADDRESSES.get(site)
    return WELL_KNOWN[known][stable(site) % len(WELL_KNOWN[known])] if known else resolve(ctx, site)


def _document_name(rng: Random, client: Client) -> str:
    name = rng.choice(DOCUMENTS.get(client.key, ("Meeting Notes", "Budget", "Report", "Schedule")))
    return f"{name} {rng.randint(1000, 9999)}"


def _web(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    site, dns = a.detail
    w = a.workday
    return outbound_session(ctx, w.host, _site_address(ctx, site), 443, a.begin, proc=w.apps["browser"],
                            dns_name=dns, ends=a.at)


def _microsoft(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    app, service = a.detail
    w = a.workday
    return outbound_session(ctx, w.host, ctx.rng.choice(WELL_KNOWN[service]), 443, a.begin, proc=w.apps[app],
                            ends=a.at)


def _document(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    """Opening a document from the desktop, an Outlook attachment, or a link in an email."""
    rng, w = ctx.rng, a.workday
    name = ctx.windows_name(w.person)
    image = rng.choices((WORD, EXCEL, ACROBAT, POWERPOINT), weights=(3, 3, 2, 0.5))[0]
    document = f"{_document_name(rng, client)}.{EXTENSIONS[image]}"
    roll = rng.random()
    if roll < 0.2:
        browser = w.apps["browser"].image
        url = f"https://{rng.choice(COMMON_SITES + CLIENT_SITES.get(client.key, ()))}/"
        command = f'"{browser}" --single-argument {url}' if browser == EDGE else f'"{browser}" -- "{url}"'
        return process_start(ctx, w.host, w.apps["outlook"], browser, command, a.at)[0]
    if roll < 0.4:
        cache = (rf"C:\Users\{name}\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook"
                 rf"\{stable(w.person.id) % 0xFFFFFFFF:08X}")
        parent, path = w.apps["outlook"], rf"{cache}\{document}"
    else:
        parent = ctx.procs.session_root(w.host, ctx.windows_user(w.person), w.day)
        path = rf"C:\Users\{name}\{'Downloads' if image == ACROBAT else 'Documents'}\{document}"
    command = f'"{image}" /n "{path}" /o ""' if image == WORD else f'"{image}" "{path}"'
    return process_start(ctx, w.host, parent, image, command, a.at)[0]


def _files(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    rng, w = ctx.rng, a.workday
    person = w.person
    operation = rng.choices(list(FILE_OPERATIONS), weights=list(FILE_OPERATIONS.values()))[0]
    extension = rng.choice(("docx", "xlsx", "pdf", "pptx"))
    document = f"{_document_name(rng, client)}.{extension}"
    tenant = client.domain.split(".")[0]
    if rng.random() < 0.4:
        workload, folder = "OneDrive", "Documents"
        site = f"https://{tenant}-my.sharepoint.com/personal/{person.upn.replace('@', '_').replace('.', '_')}"
    else:
        workload, folder = "SharePoint", "Shared Documents"
        site = f"https://{tenant}.sharepoint.com/sites/{person.department.replace(' ', '')}"
    synced = w.mode == "office" and rng.random() < 0.6
    return m365_operation(ctx, person, a.at, operation, workload, w.ip, {
        "ObjectId": f"{site}/{folder}/{document}", "SiteUrl": f"{site}/", "SourceFileName": document,
        "SourceFileExtension": extension, "SourceRelativeUrl": folder, "ItemType": "File",
        "EventSource": "SharePoint", "UserAgent": ONEDRIVE_UA if synced else EDGE_USER_AGENT,
        "Platform": "WinDesktop"})


def _share(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    return _share_logon(ctx, client, a.workday, a.at)


def _token(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    app, user_agent = ctx.rng.choice((("Microsoft Teams", TEAMS_UA), ("Microsoft Office", OUTLOOK_UA),
                                      ("OneDrive SyncEngine", ONEDRIVE_UA)))
    return _signin(ctx, a.workday, a.at, app, user_agent, DESKTOP, False, None, None)


def _block(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    url, category, _ = ctx.rng.choices(BLOCKED, weights=[b[2] for b in BLOCKED])[0]
    return web_filter_hit(ctx, a.workday.host, url, category, a.at)


def _scan(ctx: ActionContext, client: Client, a: Activity) -> EventGroup:
    """The person scans at their nearest copier: to a file share with the print fleet's account, or to email."""
    w = a.workday
    copiers = printers(client)
    copier = copiers[stable(ctx.world.seed, w.person.id, "printer") % len(copiers)]
    if a.detail == ("folder",):
        account = ctx.person_named(client, SCAN_ACCOUNT)
        return network_logon(ctx, account.sam, client.ad_domain, w.server, a.at, copier.ip, copier.name, "NTLM")
    return outbound_session(ctx, copier, ctx.rng.choice(WELL_KNOWN["microsoft_exchange_online"]), 587, a.begin,
                            sent=ctx.rng.randint(180_000, 3_500_000), rcvd=ctx.rng.randint(3_000, 9_000),
                            ends=a.at)


ACTIVITIES: dict[str, Callable[[ActionContext, Client, Activity], EventGroup]] = {
    "web": _web, "microsoft": _microsoft, "document": _document, "files": _files, "share": _share,
    "token": _token, "block": _block, "scan": _scan}


def _render_activity(ctx: ActionContext, client: Client, a: Activity, part: str) -> EventGroup:
    """`part` is "all" for an instant action, or a session's "opening" (its Windows events) or "close" (the
    firewall's line): each part renders from the same seed, so both agree, and is numbered where it is emitted."""
    if part == "all":
        return ACTIVITIES[a.kind](_with(ctx, Random(a.seed)), client, a)
    closing = part == "close"
    rendered = ACTIVITIES[a.kind](_with(ctx, Random(a.seed), _Numbering(ctx.records, closing)), client, a)
    return group([e for e in rendered.events if (e.sourcetype != "XmlWinEventLog") == closing])


# --- the day's activity in a window -----------------------------------------------------------------------------

def people_activity(ctx: ActionContext, client: Client, window: TimeWindow, *,
                    density: float = 1.0) -> list[EventGroup]:
    """Everything the client's people do in the window, as event groups in time order. `density` thins the random
    desk activity (the planned logons, app starts and sign-ins stay as they are)."""
    items: list[tuple[datetime, Callable[[], EventGroup]]] = []
    first = window.start.astimezone(ctx.tz).date() - timedelta(days=1)
    last = (window.end - timedelta(microseconds=1)).astimezone(ctx.tz).date()
    for day in (first + timedelta(days=i) for i in range((last - first).days + 1)):
        for w in _day_workdays(ctx, client, day):
            if w.first < window.end and w.last >= window.start:
                items += [(s.at, partial(_render_step, ctx, client, w, s)) for s in w.steps if s.at in window]
    for start in _slice_starts(window.start - REACH, window.end + REACH):
        for a in _slice_activities(ctx, client, start):
            if a.keep >= density:
                continue
            if a.begin == a.at:
                if a.at in window:
                    items.append((a.at, partial(_render_activity, ctx, client, a, "all")))
                continue
            if a.starts and a.begin in window:
                items.append((a.begin, partial(_render_activity, ctx, client, a, "opening")))
            if a.at in window:
                items.append((a.at, partial(_render_activity, ctx, client, a, "close")))
    items.sort(key=itemgetter(0))
    groups = [render() for _, render in items]
    return renumber(sorted((g for g in groups if g.events), key=lambda g: g.events[0].time))
