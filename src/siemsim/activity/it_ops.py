"""IT operations: Patch Tuesday, the RMM agent's scheduled scripts, nightly backups, the weekly vulnerability scan,
MSP technicians at client servers, remote support sessions, and accounts for people who join and leave.

Each local day's operations are planned ahead as timing.Moments, so any cut of time renders the same events.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from random import Random

from siemsim.actions.admin import account_disabled, group_member_added, user_created
from siemsim.actions.cloud import m365_operation
from siemsim.actions.context import SYSTEM, ActionContext, stable_guid
from siemsim.actions.logon import network_logon, rdp_logoff, rdp_logon
from siemsim.actions.network import (SVCHOST, local_deny, outbound_session, resolve, tunnel_session, vpn_login,
                                     vpn_logout)
from siemsim.actions.process import powershell_script, process_start
from siemsim.activity.people import workdays
from siemsim.activity.timing import (Moments, PerWorld, Plan, after, at_local, deferred, joined, local_days,
                                     on_grid, render)
from siemsim.formats.event import EventGroup
from siemsim.timeutil import TimeWindow
from siemsim.world.model import Client, Host, Person, World

RMM_AGENT = r"C:\Program Files (x86)\NinjaRMMAgent\NinjaRMMAgent.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
SERVICES_EXE = r"C:\Windows\System32\services.exe"
MSIEXEC = r"C:\Windows\System32\msiexec.exe"
DCOM_LAUNCH = r"C:\Windows\system32\svchost.exe -k DcomLaunch -p"
WINDOWS_KINDS = ("workstation", "server", "dc")

# Patch Tuesday: the second Tuesday's updates install that night, servers inside their maintenance window.
MOUSO = r"C:\Windows\System32\MoUsoCoreWorker.exe"
TRUSTED_INSTALLER = r"C:\Windows\servicing\TrustedInstaller.exe"
TIWORKER = (r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.22621.4601_none_"
            r"a9a0d2c9b8f1e5e3\TiWorker.exe")
PATCH_HOURS = {"workstation": (19.0, 29.0), "server": (22.0, 26.0), "dc": (22.0, 26.0)}  # local, past midnight
UPDATE_HOSTS = ("dl.delivery.mp.microsoft.com", "tlu.dl.delivery.mp.microsoft.com", "download.windowsupdate.com")
UPDATE_MB = {"workstation": (420, 980), "server": (310, 720), "dc": (310, 720)}
MSI_SHARE = 0.4  # hosts whose updates include an MSI package (the Windows Installer service starts)

# The RMM agent runs each policy at a time of day of its own on each host, within two hours of the policy's start.
RMM_SPREAD_HOURS = 2.0
RMM_POLICIES = (  # name, local start hour, weekdays, script
    ("disk", 9.0, (0, 1, 2, 3, 4),
     "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, "
     "@{n='FreeGB';e={[math]::Round($_.FreeSpace / 1GB, 1)}}, @{n='SizeGB';e={[math]::Round($_.Size / 1GB, 1)}} | "
     "ConvertTo-Json -Compress"),
    ("admins", 10.0, (0,),
     "Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass, PrincipalSource | "
     "ConvertTo-Json -Compress"),
    ("defender", 11.0, (0, 1, 2, 3, 4),
     "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, "
     "AntivirusSignatureLastUpdated, QuickScanAge | ConvertTo-Json -Compress"),
    ("services", 13.0, (0, 1, 2, 3, 4),
     "$watch = 'Spooler', 'W32Time', 'EventLog'\n"
     "Get-Service -Name $watch | Where-Object Status -ne 'Running' | ForEach-Object {\n"
     "    Start-Service -Name $_.Name\n    \"Restarted $($_.Name)\"\n}"),
    ("reboot", 15.0, (0, 1, 2, 3, 4),
     "$keys = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending',\n"
     "    'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'\n"
     "[bool]($keys | Where-Object { Test-Path -Path $_ })"),
)

# Nightly backups: Veeam on the backup server, guest processing on the file servers, then a copy offsite.
VEEAM_SERVICE = r"C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Service.exe"
VEEAM_MANAGER = r"C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Manager.exe"
BACKUP_ACCOUNT = "svc_backup"
OFFSITE = "s3.us-east-2.wasabisys.com"

# The weekly scan: Wednesday night, a sweep of the firewall's inside address, then credentialed checks over SMB.
SCAN_DAY = 2
SCAN_ACCOUNT = "svc_scan"
GATEWAY_OPEN = frozenset({22, 53, 80, 443})  # the firewall answers these inside: admin access and DNS
SCAN_PORTS = tuple(p for p in (*range(1, 1025), 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986, 8080, 8443,
                               9100) if p not in GATEWAY_OPEN)
SCAN_CHUNK = 48
SCAN_REACH = 0.75  # workstations switched on and reached at night

# MSP technicians: over the client's SSL VPN, then Remote Desktop to a server.
TECH_VISITS = (3, 6)  # per weekday
TECH_HOURS = (7.5, 16.5)
TECH_SHARE_MFG = 0.8
TOOLS = {  # the admin tools technicians open, by server role
    "any": ((r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\eventvwr.msc" /s',
             "High"),
            (r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\services.msc"', "High"),
            (r"C:\Windows\system32\ServerManager.exe", r'"C:\Windows\system32\ServerManager.exe"', "High"),
            (r"C:\Windows\system32\taskmgr.exe", r'"C:\Windows\system32\taskmgr.exe" /4', "High"),
            (r"C:\Windows\system32\cmd.exe", r'"C:\Windows\system32\cmd.exe"', "Medium"),
            (POWERSHELL, f'"{POWERSHELL}"', "Medium")),
    "dc": ((r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\dsa.msc"', "High"),
           (r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\gpmc.msc"', "High")),
    "file": ((r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\fsmgmt.msc"',
              "High"),),
}

# Remote support: ScreenConnect sessions to people at their desks.
SUPPORT_SESSIONS = (4, 8)  # per weekday
SUPPORT_HOURS = (9.25, 16.0)
SUPPORT_MINUTES = (5, 40)
SUPPORT_WEIGHTS = {"mfg": 3, "law": 2, "dental": 1, "nonprofit": 1}

# People joining and leaving: accounts are ready the business day before the first day, and disabled the first
# business day after the last.
HIRE_HOURS, LEAVER_HOURS = (9.0, 16.0), (8.0, 11.0)


def encoded(script: str) -> str:
    """The script as PowerShell's -EncodedCommand takes it: UTF-16LE, then base64."""
    return base64.b64encode(script.encode("utf-16-le")).decode()


def _windows_hosts(client: Client, *, logging: bool | None = None) -> list[Host]:
    return [h for h in client.hosts if h.kind in WINDOWS_KINDS and (logging is None or h.logs_endpoint == logging)]


def patch_tuesday(day: date) -> bool:
    return day.weekday() == 1 and 8 <= day.day <= 14


def business_day_before(day: date) -> date:
    day -= timedelta(days=1)
    while day.weekday() >= 5:
        day -= timedelta(days=1)
    return day


def first_business_day(day: date) -> date:
    while day.weekday() >= 5:
        day += timedelta(days=1)
    return day


# --- acts: what a planned moment renders -------------------------------------------------------------------------

def _start(ctx: ActionContext, host: Host, parent_image: str, parent_command: str | None, image: str,
           command_line: str, at: datetime) -> EventGroup:
    """A SYSTEM process started by a service host."""
    parent = ctx.procs.service(host, parent_image, parent_command)
    return process_start(ctx, host, parent, image, command_line, at, integrity="System")[0]


def run_encoded(ctx: ActionContext, host: Host, user: str, script: str, command_line: str, integrity: str,
                at: datetime, parent_image: str | None = None) -> EventGroup:
    """PowerShell runs an encoded script, started by a service (`parent_image`) or from the user's desktop; script
    block logging records the decoded text."""
    parent = (ctx.procs.service(host, parent_image) if parent_image
              else ctx.procs.session_root(host, user, ctx.local_day(at)))
    started = process_start(ctx, host, parent, POWERSHELL, command_line, at, user=user, integrity=integrity)[0]
    return joined(started, powershell_script(ctx, host, user, script, at + timedelta(seconds=1)))


def _rmm_script(ctx: ActionContext, host: Host, script: str, at: datetime) -> EventGroup:
    command = f'"{POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded(script)}'
    return run_encoded(ctx, host, SYSTEM, script, command, "System", at, RMM_AGENT)


def _update_download(ctx: ActionContext, host: Host, site: str, megabytes: int, begin: datetime,
                     end: datetime) -> EventGroup:
    seconds = round((end - begin).total_seconds())
    rcvd = megabytes * 1_048_576 + ctx.rng.randint(0, 999_999)
    return outbound_session(ctx, host, resolve(ctx, site), 443, begin, proc=ctx.procs.service(host, SVCHOST),
                            dns_name=site, sent=rcvd // ctx.rng.randint(40, 90), rcvd=rcvd, duration=seconds, ends=end)


def _tool(ctx: ActionContext, server: Host, user: str, image: str, command_line: str, integrity: str,
          at: datetime) -> EventGroup:
    explorer = ctx.procs.session_root(server, user, ctx.local_day(at))
    return process_start(ctx, server, explorer, image, command_line, at, user=user, integrity=integrity)[0]


def screenconnect(world: World) -> tuple[str, str]:
    """The MSP's ScreenConnect install folder (named for its key's thumbprint) and its relay host."""
    digest = hashlib.sha1(f"{world.seed}:screenconnect".encode()).hexdigest()
    return (rf"C:\Program Files (x86)\ScreenConnect Client ({digest[:16]})",
            f"instance-{digest[16:22]}-relay.screenconnect.com")


def _support(ctx: ActionContext, pc: Host, session: str, begin: datetime, end: datetime) -> EventGroup:
    folder, relay = screenconnect(ctx.world)
    service_image, viewer_image = rf"{folder}\ScreenConnect.ClientService.exe", rf"{folder}\ScreenConnect.WindowsClient.exe"
    service = ctx.procs.service(pc, service_image, f'"{service_image}" "?e=Access&y=Guest&h={relay}&p=443'
                                                   f'&s={stable_guid(ctx.world.seed, "screenconnect", pc.name)}"')
    started, viewer = process_start(ctx, pc, service, viewer_image, f'"{viewer_image}" "RunRole" "{session}" "Desktop"',
                                    begin, integrity="System")
    seconds = round((end - begin).total_seconds())
    relay_session = outbound_session(  # the technician watches the screen: most bytes go out
        ctx, pc, resolve(ctx, relay), 443, begin + timedelta(milliseconds=600), proc=viewer, dns_name=relay,
        sent=seconds * ctx.rng.randint(20_000, 80_000), rcvd=seconds * ctx.rng.randint(1_000, 4_000), duration=seconds,
        ends=end)
    return joined(started, relay_session)


# --- technician visits, shared with the lookalikes ----------------------------------------------------------------

@dataclass(frozen=True)
class Visit:
    """An MSP technician's visit to one client server: SSL VPN in, Remote Desktop, out again."""
    client: Client
    tech: Person
    server: Host
    domain: str          # the account's domain at the server: the client's AD, or the server for a local account
    from_ip: str
    tunnel_ip: str
    tunnel_id: int
    vpn_up: datetime
    logon: datetime
    logoff: datetime
    vpn_down: datetime

    @property
    def user(self) -> str:
        return f"{self.domain}\\{self.tech.sam}"


def plan_visit(world: World, rng: Random, day: date, tz, index: int, hours: tuple[float, float] = TECH_HOURS,
               minutes: tuple[float, float] = (10, 60)) -> Visit:
    client = world.client("mfg") if rng.random() < TECH_SHARE_MFG else world.client("law")
    server = rng.choice([h for h in client.hosts if h.kind in ("server", "dc") and h.logs_endpoint])
    tech = rng.choice([p for p in world.msp.people if p.role == "msp_tech"])
    vpn_up = at_local(day, rng.uniform(*hours), tz)
    logon = after(vpn_up, 20, 90, rng)
    logoff = on_grid(logon + timedelta(minutes=rng.uniform(*minutes)))
    return Visit(client, tech, server, client.ad_domain or server.name, world.msp.egress_ip,
                 f"10.212.134.{200 + index % 11}", rng.randint(100_000_000, 2_000_000_000), vpn_up, logon, logoff,
                 after(logoff, 5, 40, rng))


def visit_moments(moments: Moments, v: Visit, rng: Random,
                  work: list[tuple[datetime, Callable[[ActionContext], EventGroup]]] = ()) -> None:
    """The visit's moments: VPN up, the Remote Desktop logon, the work done in the session, the logoff, the
    firewall's line for the session, and VPN down with the tunnel's totals."""
    sam = v.tech.sam
    seconds = (v.logoff - v.logon).total_seconds()
    sent, rcvd = round(seconds * rng.randint(400, 2_500)), round(seconds * rng.randint(6_000, 40_000))
    moments.add(v.vpn_up, deferred(vpn_login, v.client, sam, v.from_ip, "US", v.vpn_up, True, tunnel_ip=v.tunnel_ip,
                                   tunnel_id=v.tunnel_id))
    moments.add(v.logon, deferred(rdp_logon, sam, v.domain, v.server, v.logon, v.tunnel_ip))
    for at, act in work:
        moments.add(at, act)
    moments.add(v.logoff, deferred(rdp_logoff, sam, v.domain, v.server, v.logoff))
    closed = after(v.logoff, 0.5, 1.5, rng)
    moments.add(closed, deferred(tunnel_session, v.client, sam, v.tunnel_ip, v.server, 3389,
                                 v.logon - timedelta(seconds=2), closed, sent=sent, rcvd=rcvd))
    moments.add(v.vpn_down, deferred(vpn_logout, v.client, sam, v.from_ip, "US", v.vpn_down, tunnel_ip=v.tunnel_ip,
                                     tunnel_id=v.tunnel_id, duration=round((v.vpn_down - v.vpn_up).total_seconds()),
                                     sent=sent + rng.randint(40_000, 400_000), rcvd=rcvd + rng.randint(90_000, 900_000)))


def tools_for(server: Host) -> tuple[tuple[str, str, str], ...]:
    return TOOLS["any"] + (TOOLS["dc"] if server.kind == "dc" else ()) + (TOOLS["file"] if "file" in server.roles else ())


def tool_act(v: Visit, tool: tuple[str, str, str], at: datetime):
    image, command_line, integrity = tool
    return deferred(_tool, v.server, v.user, image, command_line, integrity, at)


# --- planners: one local day's moments of each kind --------------------------------------------------------------

def _patching(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if not patch_tuesday(day):
        return
    for client in ctx.world.clients:
        for host in _windows_hosts(client):
            start = at_local(day, rng.uniform(*PATCH_HOURS[host.kind]), ctx.tz)
            begin = after(start, 5, 30, rng)
            end = on_grid(begin + timedelta(minutes=rng.uniform(3, 25)))
            site, megabytes = rng.choice(UPDATE_HOSTS), rng.randint(*UPDATE_MB[host.kind])
            moments.add(end, deferred(_update_download, host, site, megabytes, begin, end), begin=begin)
            if not host.logs_endpoint:
                continue
            moments.add(start, deferred(_start, host, SVCHOST, DCOM_LAUNCH, MOUSO, f"{MOUSO} -Embedding", start))
            installer = after(end, 20, 90, rng)
            moments.add(installer, deferred(_start, host, SERVICES_EXE, None, TRUSTED_INSTALLER, TRUSTED_INSTALLER,
                                            installer))
            worker = after(installer, 1, 4, rng)
            moments.add(worker, deferred(_start, host, SVCHOST, DCOM_LAUNCH, TIWORKER, f"{TIWORKER} -Embedding", worker))
            if rng.random() < MSI_SHARE:
                msi = after(worker, 180, 900, rng)
                moments.add(msi, deferred(_start, host, SERVICES_EXE, None, MSIEXEC, f"{MSIEXEC} /V", msi))


def _rmm(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    seed = ctx.world.seed
    for client in ctx.world.clients:
        for host in _windows_hosts(client, logging=True):
            for name, start, weekdays, script in RMM_POLICIES:
                if day.weekday() not in weekdays:
                    continue
                offset = Random(f"{seed}:rmm:{host.name}:{name}").uniform(0, RMM_SPREAD_HOURS)
                at = at_local(day, start + offset + rng.uniform(0, 120) / 3600, ctx.tz)
                moments.add(at, deferred(_rmm_script, host, script, at))


def _backups(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    for client in ctx.world.clients:
        server = next((h for h in client.hosts if "backup" in h.roles), None)
        if server is None or not client.ad_domain:
            continue
        job = at_local(day, 1 + rng.uniform(0, 0.1), ctx.tz)
        command = (f'"{VEEAM_MANAGER}" "startbackupjob" "owner=[vbsvc]" '
                   f'"{stable_guid(ctx.world.seed, "veeam", client.key, "job")}"')
        moments.add(job, deferred(_start, server, VEEAM_SERVICE, None, VEEAM_MANAGER, command, job))
        at = job
        for target in (h for h in client.hosts if "file" in h.roles):
            for _ in range(2):  # guest processing: the snapshot, then indexing once it is taken
                at = after(at, 120, 1500, rng)
                moments.add(at, deferred(network_logon, BACKUP_ACCOUNT, client.ad_domain, target, at, server.ip,
                                         server.name, "Kerberos"))
        begin = after(at, 300, 900, rng)
        end = on_grid(begin + timedelta(minutes=rng.uniform(35, 90)))
        seconds = round((end - begin).total_seconds())
        moments.add(end, deferred(_offsite_copy, server, rng.randint(6, 22), seconds, begin, end), begin=begin)


def _offsite_copy(ctx: ActionContext, server: Host, gigabytes: int, seconds: int, begin: datetime,
                  end: datetime) -> EventGroup:
    sent = gigabytes * 1_073_741_824 + ctx.rng.randint(0, 99_999_999)
    return outbound_session(ctx, server, resolve(ctx, OFFSITE), 443, begin, proc=ctx.procs.service(server, VEEAM_SERVICE),
                            dns_name=OFFSITE, sent=sent, rcvd=sent // ctx.rng.randint(150, 400), duration=seconds,
                            ends=end)


def _scan(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() != SCAN_DAY:
        return
    for client in ctx.world.clients:
        scanner = next((h for h in client.hosts if "scanner" in h.roles), None)
        if scanner is None or not client.ad_domain:
            continue
        sweep = at_local(day, rng.uniform(1.05, 2.8), ctx.tz)
        for i in range(0, len(SCAN_PORTS), SCAN_CHUNK):
            at = on_grid(sweep + timedelta(seconds=1.3 * i / SCAN_CHUNK))
            moments.add(at, deferred(local_deny, client, scanner.ip, list(SCAN_PORTS[i:i + SCAN_CHUNK]), at))
        for host in _windows_hosts(client):
            if host is scanner or (host.kind == "workstation" and rng.random() >= SCAN_REACH):
                continue
            at = at_local(day, rng.uniform(1.0, 2.98), ctx.tz)
            moments.add(at, deferred(network_logon, SCAN_ACCOUNT, client.ad_domain, host, at, scanner.ip,
                                     scanner.name, "NTLM"))


def _technicians(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    for index in range(rng.randint(*TECH_VISITS)):
        v = plan_visit(ctx.world, rng, day, ctx.tz, index)
        span = (v.logoff - v.logon).total_seconds()
        opened = sorted(on_grid(v.logon + timedelta(seconds=rng.uniform(30, max(span - 60, 31))))
                        for _ in range(rng.randint(1, 4)))
        tools = tools_for(v.server)
        visit_moments(moments, v, rng, [(at, tool_act(v, rng.choice(tools), at)) for at in opened])


def _remote_support(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    keys = sorted(SUPPORT_WEIGHTS)
    for _ in range(rng.randint(*SUPPORT_SESSIONS)):
        client = ctx.world.client(rng.choices(keys, weights=[SUPPORT_WEIGHTS[k] for k in keys])[0])
        begin = at_local(day, rng.uniform(*SUPPORT_HOURS), ctx.tz)
        end = on_grid(begin + timedelta(minutes=rng.uniform(*SUPPORT_MINUTES)))
        at_desks = [w for w in workdays(ctx, client, day) if w.mode == "office" and w.host is not None
                    and w.host.kind == "workstation" and w.host.logs_endpoint and w.at_desk(begin)
                    and w.plan.leave > end]
        if not at_desks:
            continue
        w = rng.choice(at_desks)
        session = stable_guid(ctx.world.seed, "support", day, w.person.id, begin.isoformat())
        moments.add(end, deferred(_support, w.host, session, begin, end), begin=begin)


def _joiners_and_leavers(ctx: ActionContext, day: date, rng: Random, moments: Moments) -> None:
    if day.weekday() >= 5:
        return
    msp = ctx.world.msp
    techs = [p for p in msp.people if p.role == "msp_tech"]
    for client in ctx.world.clients:
        hires = [p for p in client.people if p.hired and business_day_before(p.hired) == day]
        leavers = [p for p in client.people if p.leaves and first_business_day(p.leaves) == day]
        for person, hours in [(p, HIRE_HOURS) for p in hires] + [(p, LEAVER_HOURS) for p in leavers]:
            at = at_local(day, rng.uniform(*hours), ctx.tz)
            joining = person in hires
            if client.ad_domain:
                admins = [p for p in client.people if p.role == "it_admin" and p.employed_on(day)]
                admin, dc = rng.choice(admins), rng.choice(ctx.domain_controllers(client))
                if joining:
                    moments.add(at, deferred(user_created, admin.sam, client.ad_domain, person.sam, dc, at))
                    joined_at = after(at, 40, 180, rng)
                    moments.add(joined_at, deferred(group_member_added, admin.sam, client.ad_domain, person.sam,
                                                    person.department, dc, joined_at))
                else:
                    moments.add(at, deferred(account_disabled, admin.sam, client.ad_domain, person.sam, dc, at))
                continue
            tech = rng.choice(techs)
            extra = {"AzureActiveDirectoryEventType": 1, "ObjectId": person.upn,
                     "Actor": [{"ID": tech.upn, "Type": 5}, {"ID": ctx.object_id(tech), "Type": 2}],
                     "ActorContextId": msp.tenant_id,  # a partner technician, working in the client's tenant
                     "Target": [{"ID": f"User_{ctx.object_id(person)}", "Type": 2}, {"ID": person.upn, "Type": 5}],
                     "TargetContextId": client.tenant_id}
            operation = "Add user." if joining else "Disable account."
            moments.add(at, deferred(m365_operation, tech, at, operation, "AzureActiveDirectory", msp.egress_ip, extra,
                                     tenant=client))


PLANNERS = (("patch", _patching), ("rmm", _rmm), ("backup", _backups), ("scan", _scan), ("tech", _technicians),
            ("support", _remote_support), ("accounts", _joiners_and_leavers))
_PLANS = PerWorld(16)


def _build(ctx: ActionContext, day: date) -> Plan:
    out = []
    for name, planner in PLANNERS:
        prefix = f"{ctx.world.seed}:it:{name}:{day}"
        moments = Moments(prefix)
        planner(ctx, day, Random(prefix), moments)
        out += moments
    return Plan(out)


def day_plan(ctx: ActionContext, day: date) -> Plan:
    """The IT operations planned for a local day."""
    return _PLANS.get(ctx.world, (day, str(ctx.tz), ctx.procs.seed), lambda: _build(ctx, day))


def it_activity(ctx: ActionContext, window: TimeWindow) -> list[EventGroup]:
    """Everything IT does in the window, as event groups in time order."""
    items = []
    for day in local_days(window, ctx.tz):
        items += day_plan(ctx, day).due(ctx, window)
    return render(items)
