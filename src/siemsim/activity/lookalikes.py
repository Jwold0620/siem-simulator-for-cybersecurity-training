"""Deliberate lookalikes: activity that looks like an attack and isn't.

A device that keeps trying an old saved password, a mailbox remote volunteers share from several states, software
deployments that install services, and a technician pasting an encoded command from a runbook. (People travelling
and the helpdesk unlocking an account come with the people's own days.) Every group is essential: a tight daily
budget never drops them, because telling them from attacks is the skill being trained.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date, datetime, timedelta
from random import Random

from siemsim.actions.admin import service_installed
from siemsim.actions.cloud import cloud_signin
from siemsim.actions.context import SYSTEM, ActionContext
from siemsim.actions.logon import failed_logon, network_logon
from siemsim.actions.process import process_start
from siemsim.activity.it_ops import (MSIEXEC, POWERSHELL, RMM_AGENT, SERVICES_EXE, encoded, plan_visit, run_encoded,
                                     tool_act, tools_for, visit_moments)
from siemsim.activity.people import MFA, Workday, workdays
from siemsim.activity.timing import Moments, PerWorld, Plan, after, at_local, deferred, local_days, render
from siemsim.formats.event import EventGroup
from siemsim.timeutil import TimeWindow
from siemsim.world.addresses import external_ip, geolocate
from siemsim.world.model import Host, World

# A saved old password: a PC reconnecting a mapped drive on site, or a phone app in the cloud whose token the
# password change revoked. An old password doesn't count towards lockout, so the account never locks.
# Per weekday, the rates are sized against the rules: lookalikes alone raise 1 to 4 alerts an hour in office hours
# (tests/e2e/test_alert_rate.py), for some 1,600 people and 580 computers.
STALE_BURSTS = (5, 9)        # per weekday, alternating the two kinds
STALE_FAILURES = (10, 25)
SHARE_RETRY = (30, 120)      # seconds between a PC's attempts to reconnect the drive
PHONE_RETRY = (90, 360)      # seconds between a phone app's background refreshes
FIXED_AFTER = (60, 600)      # seconds from the last failure until the person updates the saved password
BAD_PASSWORD, WRONG_PASSWORD = "0xc000006d", "0xc000006a"
REVOKED_TOKEN = 50173
OUTLOOK_MOBILE_UA = "Outlook-iOS/2.0 (iPhone; iOS 18.2; Scale/3.00)"
MOBILE_CLIENTS = "Mobile Apps and Desktop clients"

# The nonprofit's shared volunteer mailbox: the same few remote volunteers, in different states, without MFA.
SHARED_POOL = 8
SHARED_PER_DAY = (2, 4)
SHARED_SIGNINS = (1, 3)      # per volunteer per day
SHARED_HOURS = (8.0, 21.5)
SHARED_APPS = ("One Outlook Web", "OfficeHome")
HOME_BROWSERS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 "
    "Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 "
    "Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 "
    "Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 "
    "Mobile/15E148 Safari/604.1",
)

# Software deployments: PDQ Deploy pushed by the manufacturer's IT, or an MSI the MSP's RMM agent installs.
DEPLOYMENTS = (7, 11)        # per weekday, alternating the two kinds
DEPLOY_HOURS = (9.5, 16.5)
PDQ_RUNNER = r"C:\Windows\AdminArsenal\PDQDeployRunner\service-1\PDQDeployRunner-1.exe"
PDQ_PACKAGES = ("7z2409-x64.msi", "ZoomInstallerFull.msi", "googlechromestandaloneenterprise64.msi",
                "FortiClientVPN.msi", "AcroRdrDCx642400520320_MUI.msi")
RMM_PRODUCTS = (  # the MSI, then the service it installs: name, image, the command line the service starts with
    ("AcroRdrDCx642400520320_MUI.msi", "AdobeARMservice",
     r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\armsvc.exe", None),
    ("Firefox Setup 133.0.msi", "MozillaMaintenance",
     r"C:\Program Files (x86)\Mozilla Maintenance Service\maintenanceservice.exe", None),
    ("googlechromestandaloneenterprise64.msi", "GoogleChromeElevationService",
     r"C:\Program Files\Google\Chrome\Application\131.0.6778.205\elevation_service.exe", None),
    ("MicrosoftEdgeEnterpriseX64.msi", "edgeupdate",
     r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", "/svc"),
)

# A technician runs an encoded command from the MSP's runbook during a visit to a client server.
HAND_RUN = (3, 5)            # per weekday; with the IT visits' six, each visit keeps its own VPN pool address
RUNBOOK = (  # where it applies, the script
    ("any", "Get-ChildItem -Path Cert:\\LocalMachine\\My | Where-Object { $_.NotAfter -lt (Get-Date).AddDays(30) } |\n"
            "    Select-Object Subject, Thumbprint, NotAfter"),
    ("any", "Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-1)} "
            "-MaxEvents 50 |\n    Select-Object TimeCreated, ProviderName, Id, Message"),
    ("any", "Get-Volume | Where-Object DriveLetter | Select-Object DriveLetter, FileSystemLabel,\n"
            "    @{n='FreeGB';e={[math]::Round($_.SizeRemaining / 1GB, 1)}}"),
    ("any", "Stop-Service -Name Spooler -Force\n"
            "Remove-Item -Path \"$env:SystemRoot\\System32\\spool\\PRINTERS\\*\" -Force\n"
            "Start-Service -Name Spooler"),
    ("file", "Get-SmbOpenFile | Group-Object -Property ClientUserName | Sort-Object -Property Count -Descending |\n"
             "    Select-Object -First 10 Name, Count"),
    ("dc", "Get-ADUser -Filter 'Enabled -eq $true' -Properties LastLogonDate |\n"
           "    Where-Object { $_.LastLogonDate -lt (Get-Date).AddDays(-90) } | Select-Object SamAccountName, LastLogonDate"),
)


def _desk_moment(rng: Random, w: Workday, margin: timedelta = timedelta(hours=1)) -> datetime | None:
    """A random moment the person is at their desk, at least `margin` before they leave."""
    if w.desk_from is None:
        return None
    for _ in range(8):
        span = (w.plan.leave - margin - w.desk_from).total_seconds()
        if span <= 0:
            return None
        moment = w.desk_from + timedelta(seconds=rng.uniform(0, span))
        if w.at_desk(moment):
            return moment
    return None


# --- acts --------------------------------------------------------------------------------------------------------

def _start(ctx: ActionContext, host: Host, parent_image: str, image: str, command_line: str,
           at: datetime) -> EventGroup:
    return process_start(ctx, host, ctx.procs.service(host, parent_image), image, command_line, at,
                         integrity="System")[0]


def _pdq_install(ctx: ActionContext, target: Host, runner_at: datetime, command_line: str, at: datetime) -> EventGroup:
    """The PDQ runner, started by the service it installed at `runner_at`, runs the package's MSI."""
    runner = ctx.procs.child(ctx.procs.service(target, SERVICES_EXE), target, PDQ_RUNNER, PDQ_RUNNER, SYSTEM, runner_at)
    return process_start(ctx, target, runner, MSIEXEC, command_line, at, integrity="System")[0]


# --- planners ----------------------------------------------------------------------------------------------------

def _stale_passwords(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    for i in range(rng.randint(*STALE_BURSTS)):
        (_share_burst if (day.toordinal() + i) % 2 else _phone_burst)(ctx, day, rng, moments)


def _share_burst(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    """A PC keeps reconnecting a mapped drive with the saved old password, until the person updates it."""
    candidates = [(c, w) for c in ctx.world.clients for w in workdays(ctx, c, day)
                  if w.mode == "office" and w.host is not None and w.server is not None
                  and w.person.role != "it_admin"]
    if not candidates:
        return
    client, w = rng.choice(candidates)
    at = _desk_moment(rng, w)
    if at is None:
        return
    account, domain = w.person.sam, client.ad_domain or w.server.name
    for _ in range(rng.randint(*STALE_FAILURES)):
        at = after(at, *SHARE_RETRY, rng)
        moments.add(at, deferred(failed_logon, account, domain, w.server, at, w.host.ip, 3, BAD_PASSWORD,
                                 WRONG_PASSWORD))
    fixed = after(at, *FIXED_AFTER, rng)
    moments.add(fixed, deferred(network_logon, account, domain, w.server, fixed, w.host.ip, w.host.name, "NTLM"))


def _phone_burst(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    """After a password change, a phone's mail app keeps refreshing with its revoked token, until the person signs
    in again on the phone."""
    candidates = [w for c in ctx.world.clients for w in workdays(ctx, c, day) if w.desk_from is not None]
    if not candidates:
        return
    w = rng.choice(candidates)
    at = _desk_moment(rng, w)
    if at is None:
        return
    country, city = geolocate(w.ip)
    for _ in range(rng.randint(*STALE_FAILURES)):
        at = after(at, *PHONE_RETRY, rng)
        moments.add(at, deferred(cloud_signin, w.person, at, w.ip, country, city, success=False,
                                 error_code=REVOKED_TOKEN, interactive=False, user_agent=OUTLOOK_MOBILE_UA,
                                 client_app=MOBILE_CLIENTS))
    fixed = after(at, *FIXED_AFTER, rng)
    moments.add(fixed, deferred(cloud_signin, w.person, fixed, w.ip, country, city, mfa=MFA,
                                user_agent=OUTLOOK_MOBILE_UA, client_app=MOBILE_CLIENTS))


_POOLS = PerWorld(4)


def volunteer_addresses(world: World) -> tuple[tuple[str, str], ...]:
    """The remote volunteers who use the shared mailbox: one home address each, in different US cities."""
    def build() -> tuple[tuple[str, str], ...]:
        out: list[tuple[str, str]] = []
        cities: set[str] = set()
        i = 0
        while len(out) < SHARED_POOL:
            ip = external_ip(Random(f"{world.seed}:shared:{i}"), country="US", kind="residential")
            city = geolocate(ip)[1]
            if city not in cities:
                cities.add(city)
                out.append((ip, city))
            i += 1
        return tuple(out)
    return _POOLS.get(world, ("volunteers",), build)


def _shared_mailbox(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    pool = volunteer_addresses(ctx.world)
    for client in ctx.world.clients:
        for shared in (p for p in client.people if p.role == "shared" and p.employed_on(day)):
            for volunteer in rng.sample(range(len(pool)), rng.randint(*SHARED_PER_DAY)):
                ip, city = pool[volunteer]
                browser = HOME_BROWSERS[volunteer % len(HOME_BROWSERS)]
                for _ in range(rng.randint(*SHARED_SIGNINS)):
                    at = at_local(day, rng.uniform(*SHARED_HOURS), ctx.tz)
                    moments.add(at, deferred(cloud_signin, shared, at, ip, "US", city, app=rng.choice(SHARED_APPS),
                                             user_agent=browser, client_app="Browser"))


def _deployments(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    for i in range(rng.randint(*DEPLOYMENTS)):
        (_pdq_deployment if (day.toordinal() + i) % 2 else _rmm_deployment)(ctx, day, rng, moments)


def _pdq_deployment(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    """An IT admin pushes a package with PDQ Deploy: a network logon, the runner service installed (4697) under the
    admin's account, the runner started, and the MSI run."""
    for client in (c for c in ctx.world.clients if c.ad_domain):
        at = at_local(day, rng.uniform(*DEPLOY_HOURS), ctx.tz)
        admins = [w for w in workdays(ctx, client, day)
                  if w.person.role == "it_admin" and w.host is not None and w.at_desk(at)]
        if not admins:
            continue
        admin = rng.choice(admins)
        target = rng.choice([h for h in client.hosts if h.kind == "workstation" and h.logs_endpoint
                             and h.name != admin.host.name])
        sam = admin.person.sam
        moments.add(at, deferred(network_logon, sam, client.ad_domain, target, at, admin.host.ip, admin.host.name,
                                 "Kerberos"))
        installed = after(at, 1.5, 3, rng)
        moments.add(installed, deferred(service_installed, target, "PDQDeployRunner-1", PDQ_RUNNER,
                                        f"{client.ad_domain}\\{sam}", installed))
        runner_at = after(installed, 1, 3, rng)
        moments.add(runner_at, deferred(_start, target, SERVICES_EXE, PDQ_RUNNER, PDQ_RUNNER, runner_at))
        msi_at = after(runner_at, 10, 30, rng)
        package = rf"C:\Windows\AdminArsenal\PDQDeployRunner\service-1\exec\{rng.choice(PDQ_PACKAGES)}"
        moments.add(msi_at, deferred(_pdq_install, target, runner_at,
                                     f'"{MSIEXEC}" /i "{package}" /qn /norestart ALLUSERS=1', msi_at))
        return


def _rmm_deployment(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    """The RMM agent installs an application: msiexec as SYSTEM, the product's service installed by the computer
    itself (4697), then started."""
    hosts = [h for c in ctx.world.clients for h in c.hosts if h.kind == "workstation" and h.logs_endpoint]
    target = rng.choice(hosts)
    msi, name, image, arguments = rng.choice(RMM_PRODUCTS)
    at = at_local(day, rng.uniform(*DEPLOY_HOURS), ctx.tz)
    moments.add(at, deferred(_start, target, RMM_AGENT, MSIEXEC,
                             f'"{MSIEXEC}" /i "C:\\ProgramData\\NinjaRMMAgent\\download\\{msi}" /qn /norestart', at))
    command_line = f'"{image}" {arguments}' if arguments else f'"{image}"'
    installed = after(at, 20, 75, rng)
    moments.add(installed, deferred(service_installed, target, name, command_line, SYSTEM, installed))
    started = after(installed, 1, 4, rng)
    moments.add(started, deferred(_start, target, SERVICES_EXE, image, command_line, started))


def _hand_run_commands(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    for index in range(rng.randint(*HAND_RUN)):
        v = plan_visit(ctx.world, rng, day, ctx.tz, 6 + index, hours=(8.0, 16.0), minutes=(15, 60))
        roles = {"any", v.server.kind, *v.server.roles}
        script = rng.choice([text for where, text in RUNBOOK if where in roles])
        command = f'"{POWERSHELL}" -NoProfile -EncodedCommand {encoded(script)}'
        pasted = after(v.logon, 120, 480, rng)
        tool = after(pasted, 60, 360, rng)
        visit_moments(moments, v, rng, [
            (pasted, deferred(run_encoded, v.server, v.user, script, command, "High", pasted)),
            (tool, tool_act(v, rng.choice(tools_for(v.server)), tool))])


PLANNERS = (("stale", _stale_passwords), ("shared", _shared_mailbox), ("deploy", _deployments),
            ("handrun", _hand_run_commands))
_PLANS = PerWorld(16)


def _build(ctx: ActionContext, day: date) -> Plan:
    out = []
    for name, planner in PLANNERS:
        prefix = f"{ctx.world.seed}:lookalike:{name}:{day}"
        moments = Moments(prefix)
        planner(ctx, day, Random(prefix), moments)
        out += moments
    return Plan(out)


def day_plan(ctx: ActionContext, day: date) -> Plan:
    """The lookalikes planned for a local day."""
    return _PLANS.get(ctx.world, (day, str(ctx.tz), ctx.procs.seed), lambda: _build(ctx, day))


def lookalike_activity(ctx: ActionContext, window: TimeWindow) -> list[EventGroup]:
    """The lookalikes in the window, as essential event groups in time order."""
    items = []
    for day in local_days(window, ctx.tz):
        items += day_plan(ctx, day).due(ctx, window)
    return [replace(g, essential=True) for g in render(items)]
