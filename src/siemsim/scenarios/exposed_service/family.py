"""exposed_service: password guessing against an internet-facing Remote Desktop port, then persistence.

Two servers accept Remote Desktop straight from the internet through a port forward (role internet_exposed):
LAW-SRV01, a standalone file server whose local Administrator has no lockout, and MFG-APP01, joined to the IRONVALE
domain where an account locks after five bad passwords. So law is guessed and mfg is sprayed. The twin is a
Ridgeline technician who connects straight to the port instead of through the VPN.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from random import Random

from siemsim.actions.admin import group_member_added, service_installed, user_created
from siemsim.actions.context import ActionContext
from siemsim.actions.logon import failed_logon, network_logon, rdp_logoff, rdp_logon
from siemsim.actions.network import inbound_session
from siemsim.actions.process import file_created, process_start
from siemsim.activity.people import workdays
from siemsim.engine.attack import attacker_intel, attacker_ip, known_addresses
from siemsim.engine.family import IncidentPlan, IncidentTruth, IntelEntry, PlannedStage, StageContext, staff
from siemsim.formats.event import Event, EventGroup
from siemsim.formats.validate import parse_fields
from siemsim.world.addresses import geolocate
from siemsim.world.model import Client, Host, Person, World

SERVERS = {"law": "LAW-SRV01", "mfg": "MFG-APP01"}
BAD_PASSWORD, WRONG_PASSWORD, NO_SUCH_USER = "0xc000006d", "0xc000006a", "0xc0000064"
CMD = r"C:\Windows\System32\cmd.exe"
EXPLORER = r"C:\Windows\explorer.exe"
COMMANDS = {
    "whoami /all": (r"C:\Windows\System32\whoami.exe", "T1033"),
    "net localgroup administrators": (r"C:\Windows\System32\net.exe", "T1069.001"),
    "ipconfig /all": (r"C:\Windows\System32\ipconfig.exe", "T1016"),
    "systeminfo": (r"C:\Windows\System32\systeminfo.exe", "T1082"),
    'net group "domain admins" /domain': (r"C:\Windows\System32\net.exe", "T1069.002"),
}
LAW_COMMANDS = ("whoami /all", "net localgroup administrators", "ipconfig /all", "systeminfo")
FAKE_NAMES = ("admin", "test", "ftpuser", "sql", "scanner", "backup", "oracle", "guest", "operator", "service")
NEW_ACCOUNTS = ("helpdesk", "svcadmin", "backupadm", "wsupport", "updatesvc")
SERVICE_NAMES = ("WinUpdateSvc", "SysMonitor", "UpdateCheckSvc", "HealthAgent")
PUBLIC_FOLDERS = (r"C:\Users\Public", r"C:\Users\Public\Libraries", r"C:\ProgramData")
TOOL_EXES = ("updchk.exe", "svc-host.exe", "winupd.exe", "msupdate.exe")
UPDATES = {  # the server's own application update, which the technician twin sometimes installs
    "mfg": ("ForgelineUpdateSvc", r"C:\Program Files\Forgeline\ERP Client\updater\ForgelineUpdate.exe"),
}
CONSOLES = (
    (r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\services.msc"'),
    (r"C:\Windows\system32\mmc.exe", r'"C:\Windows\system32\mmc.exe" "C:\Windows\system32\eventvwr.msc" /s'),
    (r"C:\Windows\system32\ServerManager.exe", r'"C:\Windows\system32\ServerManager.exe"'),
    (r"C:\Windows\system32\taskmgr.exe", r'"C:\Windows\system32\taskmgr.exe" /4'),
)
MARGIN = 30.0  # seconds kept clear before latest_end
HINTS = [
    "Where is this Remote Desktop sign-in coming from? Compare its address with the ones this account and this "
    "server usually see.",
    "Look at what came just before the sign-in: how many password failures, for how many accounts, from that same "
    "address, and over how long.",
    "Ridgeline's technicians reach these servers through the SSL VPN, not straight from the internet. Check whether "
    "this address is the MSP, and whether a VPN tunnel came up first.",
]


@dataclass(frozen=True)
class _Attack:
    client: Client
    server: Host
    account: str          # the account the attacker gets in with
    domain: str           # that account's domain at the server: the client's AD, or the server for a local account
    person_id: str | None  # the person the account belongs to, or None for the built-in Administrator
    variant: str          # "guess" (one account, no lockout) or "spray" (many accounts, one try each)
    ip: str
    country: str
    tries: tuple[tuple[str, str, str], ...]  # (account, status, sub_status) for each failed attempt, in order
    commands: tuple[str, ...]
    persistence: str      # "account" or "service"
    new_account: str
    service_name: str
    program: str


@dataclass(frozen=True)
class _Errand:
    client: Client
    server: Host
    tech: Person
    domain: str
    start: datetime
    misses: int
    consoles: int
    update: bool


def _layout(rng: Random, start: datetime, latest_end: datetime, spans: list[float],
            gaps: list[float]) -> tuple[list[datetime], float]:
    """Each stage's time, and the scale its spans shrink by: a lead before the first stage, each span and the gap
    after it, compressed together when the window is short."""
    lead = rng.uniform(20, 120)
    room = (latest_end - start).total_seconds() - MARGIN
    scale = min(1.0, room / (lead + sum(spans) + sum(gaps)))
    times, t = [], start + timedelta(seconds=lead * scale)
    for span, gap in zip(spans, [*gaps, 0.0]):
        times.append(t)
        t += timedelta(seconds=(span + gap) * scale)
    return times, scale


def _after(at: datetime, seconds: float) -> datetime:
    return at + timedelta(seconds=seconds)


def _of(group: EventGroup, event_id: int, logon_type: str | None = None) -> Event:
    """The one event in a group with this EventID (and logon type, when given); for marking key events."""
    for event in group.events:
        fields = parse_fields(event)
        if fields.get("EventID") == str(event_id) and (logon_type is None or fields.get("LogonType") == logon_type):
            return event
    raise LookupError(f"no {event_id} in group")


def _order(groups: list[EventGroup]) -> list[EventGroup]:
    return sorted(groups, key=lambda g: min(e.time for e in g.events))


def _connection(a: _Attack, ctx: ActionContext, at: datetime, *, duration: float) -> EventGroup:
    return inbound_session(ctx, a.client, a.ip, a.country, a.server, 3389, at, "accept", duration=round(duration))


# --- the real thing --------------------------------------------------------------------------------------------

def _access(a: _Attack, sc: StageContext, at: datetime, span: float) -> list[EventGroup]:
    """Stage 1: every try is its own connection to port 3389. Each miss fails; the last account's password works."""
    ctx, rng = sc.action, sc.action.rng
    groups: list[EventGroup] = []
    offsets = sorted(rng.uniform(0, span * 0.9) for _ in a.tries)
    misses = []
    for (account, status, sub_status), offset in zip(a.tries, offsets):
        fail = failed_logon(ctx, account, a.domain, a.server, _after(at, offset), a.ip, 3, status, sub_status)
        groups += [fail, _connection(a, ctx, _after(at, offset), duration=rng.uniform(0, 3))]
        misses.append(fail)
    hit_at = _after(at, span)
    success = network_logon(ctx, a.account, a.domain, a.server, hit_at, a.ip, None, "NTLM")
    groups += [success, _connection(a, ctx, hit_at, duration=rng.uniform(0, 3))]
    if a.variant == "spray":
        sc.key(_of(misses[0], 4625), f"The first of {len(misses)} wrong-password attempts from {a.ip}, one for each "
                                     "of many accounts")
    else:
        sc.key(_of(misses[0], 4625), f"The first of {len(misses)} wrong-password attempts at {a.account} from {a.ip}")
    sc.key(_of(success, 4624), f"The password for {a.account} works, from the same address")
    return groups


def _recon(a: _Attack, sc: StageContext, at: datetime, span: float) -> list[EventGroup]:
    """Stage 2: the Remote Desktop sign-in, then a few commands that look the server and the network over."""
    ctx, rng = sc.action, sc.action.rng
    user = f"{a.domain}\\{a.account}"
    rdp = rdp_logon(ctx, a.account, a.domain, a.server, at, a.ip)
    sc.key(_of(rdp, 4624, "10"), f"A Remote Desktop sign-in for {a.account} from {a.ip}, straight off the internet")
    explorer = ctx.procs.session_root(a.server, user, ctx.local_day(at))
    shell_group, shell = process_start(ctx, a.server, explorer, CMD, f'"{CMD}"', _after(at, rng.uniform(2, 8)),
                                       user=user, integrity="High")
    groups = [rdp, shell_group]
    offsets = sorted(rng.uniform(span * 0.2, span) for _ in a.commands)
    for i, (command, offset) in enumerate(zip(a.commands, offsets)):
        image = COMMANDS[command][0]
        started, _ = process_start(ctx, a.server, shell, image, command, _after(at, offset), user=user,
                                   integrity="High")
        groups.append(started)
        if i == 0:
            sc.key(_of(started, 4688), f"{a.account} runs {command!r} on {a.server.name}")
    return groups


def _persist(a: _Attack, sc: StageContext, at: datetime, span: float, open_at: datetime) -> list[EventGroup]:
    """Stage 3: a way back in, then the attacker disconnects and the firewall logs the whole Remote Desktop
    connection. open_at is when the Remote Desktop session began, in stage 2."""
    ctx, rng = sc.action, sc.action.rng
    user = f"{a.domain}\\{a.account}"
    groups: list[EventGroup] = []
    if a.persistence == "account":
        created = user_created(ctx, a.account, a.domain, a.new_account, a.server, _after(at, span * 0.3))
        added = group_member_added(ctx, a.account, a.domain, f"{a.server.name}\\{a.new_account}", "Administrators",
                                   a.server, _after(at, span * 0.5))
        groups += [created, added]
        sc.key(_of(created, 4720), f"A new local account {a.new_account!r} created on {a.server.name}")
        sc.key(_of(added, 4732), f"{a.new_account!r} added to the local Administrators group")
    else:
        explorer = ctx.procs.session_root(a.server, user, ctx.local_day(at))
        copied = file_created(ctx, a.server, explorer, a.program, _after(at, span * 0.3))
        installed = service_installed(ctx, a.server, a.service_name, a.program, user, _after(at, span * 0.5),
                                      start_type="2")
        groups += [copied, installed]
        sc.key(copied.events[0], f"{a.program} dropped into a public folder on {a.server.name}")
        sc.key(_of(installed, 4697), f"A service {a.service_name!r} installed to run {a.program} at every start")
    close_at = _after(at, span)
    groups.append(_connection(a, ctx, open_at, duration=(close_at - open_at).total_seconds()))
    return groups


def _stage1(a, span, scale, sc, at):
    return _order(_access(a, sc, at, span * scale))


def _stage2(a, span, scale, sc, at):
    return _order(_recon(a, sc, at, span * scale))


def _stage3(a, span, scale, open_at, sc, at):
    return _order(_persist(a, sc, at, span * scale, open_at))


def _single(a, spans, scale, sc, at):
    """Tier 1: the guessing, then the Remote Desktop sign-in and one command, in one stage."""
    access, gap, recon = (s * scale for s in spans)
    groups = _access(a, sc, at, access)
    rdp_at = _after(at, access + gap)
    user = f"{a.domain}\\{a.account}"
    rdp = rdp_logon(sc.action, a.account, a.domain, a.server, rdp_at, a.ip)
    sc.key(_of(rdp, 4624, "10"), f"A Remote Desktop sign-in for {a.account} from {a.ip}, straight off the internet")
    explorer = sc.action.procs.session_root(a.server, user, sc.action.local_day(rdp_at))
    started, _ = process_start(sc.action, a.server, explorer, COMMANDS["whoami /all"][0], "whoami /all",
                               _after(rdp_at, recon * 0.5), user=user, integrity="High")
    return _order([*groups, rdp, started])


# --- the twin: a technician's direct Remote Desktop session ----------------------------------------------------

def _whereabouts(ctx: ActionContext, e: _Errand) -> str:
    """The technician's address when the session begins: the MSP office during their workday, otherwise home. Read
    once, at the incident's start, so the one connection keeps the one address."""
    day = next((w for w in workdays(ctx, ctx.world.msp, ctx.local_day(e.start)) if w.person.id == e.tech.id), None)
    if day is None:
        return e.tech.home_ip
    if day.mode == "travel" or day.plan.arrive <= e.start <= day.plan.leave:
        return day.ip
    return e.tech.home_ip


def _twin_connection(e: _Errand, ctx: ActionContext, ip: str, at: datetime, *, duration: float) -> EventGroup:
    return inbound_session(ctx, e.client, ip, geolocate(ip)[0], e.server, 3389, at, "accept", duration=round(duration))


def _twin_access(e: _Errand, sc: StageContext, at: datetime, span: float) -> tuple[list[EventGroup], str, datetime]:
    ctx, rng = sc.action, sc.action.rng
    ip = _whereabouts(ctx, e)
    groups: list[EventGroup] = []
    offsets = sorted(rng.uniform(0, span * 0.6) for _ in range(e.misses))
    for offset in offsets:
        groups += [failed_logon(ctx, e.tech.sam, e.domain, e.server, _after(at, offset), ip, 3, BAD_PASSWORD,
                                WRONG_PASSWORD),
                   _twin_connection(e, ctx, ip, _after(at, offset), duration=rng.uniform(0, 3))]
    rdp_at = _after(at, span)
    rdp = rdp_logon(ctx, e.tech.sam, e.domain, e.server, rdp_at, ip)
    groups.append(rdp)
    sc.key(_of(rdp, 4624, "10"), f"{e.tech.display_name} signs in over Remote Desktop from {ip}")
    return groups, ip, rdp_at


def _twin_admin(e: _Errand, sc: StageContext, at: datetime, span: float) -> list[EventGroup]:
    ctx, rng = sc.action, sc.action.rng
    user = f"{e.domain}\\{e.tech.sam}"
    explorer = ctx.procs.session_root(e.server, user, ctx.local_day(at))
    groups: list[EventGroup] = []
    offsets = sorted(rng.uniform(0, span) for _ in range(e.consoles))
    for i, ((image, command), offset) in enumerate(zip(rng.sample(CONSOLES, e.consoles), offsets)):
        started, _ = process_start(ctx, e.server, explorer, image, command, _after(at, offset), user=user,
                                   integrity="High")
        groups.append(started)
        if i == 0:
            sc.key(_of(started, 4688), f"{e.tech.display_name} opens an admin console on {e.server.name}")
    if e.update:
        service_name, program = UPDATES[e.client.key]
        groups.append(service_installed(ctx, e.server, service_name, program, "NT AUTHORITY\\SYSTEM",
                                        _after(at, span)))
    return groups


def _twin_signoff(e: _Errand, sc: StageContext, at: datetime, span: float, ip: str, open_at: datetime
                  ) -> list[EventGroup]:
    ctx = sc.action
    off_at = _after(at, span * 0.5)
    close_at = _after(at, span)
    off = rdp_logoff(ctx, e.tech.sam, e.domain, e.server, off_at)
    sc.key(_of(off, 4647), f"{e.tech.display_name} signs off {e.server.name}")
    return [off, _twin_connection(e, ctx, ip, open_at, duration=(close_at - open_at).total_seconds())]


def _errand1(e, spans, scale, sc, at):
    groups, ip, rdp_at = _twin_access(e, sc, at, spans[0] * scale)
    groups += _twin_admin(e, sc, _after(at, (spans[0] + spans[1]) * scale), spans[2] * scale)
    return _order(groups)


def _twin_stage1(e, span, scale, sc, at):
    return _order(_twin_access(e, sc, at, span * scale)[0])


def _twin_stage2(e, span, scale, sc, at):
    return _order(_twin_admin(e, sc, at, span * scale))


def _twin_stage3(e, span, scale, open_at, sc, at):
    ip = _whereabouts(sc.action, e)
    return _order(_twin_signoff(e, sc, at, span * scale, ip, open_at))


# --- planning --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ExposedService:
    family_id: str = "exposed_service"
    tiers: frozenset[int] = frozenset({1, 2})

    def plan(self, world: World, rng: Random, start: datetime, latest_end: datetime, tier: int, twin: bool,
             incident_id: str) -> IncidentPlan:
        client = rng.choice([world.client(key) for key in sorted(SERVERS)])
        if twin:
            return self._twin(world, rng, client, start, latest_end, tier, incident_id)
        return self._real(world, rng, client, start, latest_end, tier, incident_id)

    def _real(self, world: World, rng: Random, client: Client, start: datetime, latest_end: datetime, tier: int,
              incident_id: str) -> IncidentPlan:
        server = world.host(SERVERS[client.key])
        people = staff(client, start, latest_end)
        ip, country = attacker_ip(rng, avoid=known_addresses(world))
        if client.key == "law":
            variant, account, domain, person_id, users = "guess", "Administrator", server.name, None, set()
            tries = tuple((account, BAD_PASSWORD, WRONG_PASSWORD) for _ in range(rng.randint(12, 30)))
            commands = _pick_commands(rng, LAW_COMMANDS)
        else:
            victim = rng.choice([p for p in people if p.role == "it_admin"])
            variant, account, domain, person_id, users = "spray", victim.sam, client.ad_domain, victim.id, {victim.id}
            tries = _spray_tries(rng, client, people, victim)
            commands = _pick_commands(rng, tuple(COMMANDS))
        persistence = rng.choice(("account", "service"))
        a = _Attack(
            client=client, server=server, account=account, domain=domain, person_id=person_id, variant=variant,
            ip=ip, country=country, tries=tries, commands=commands, persistence=persistence,
            new_account=rng.choice(NEW_ACCOUNTS), service_name=rng.choice(SERVICE_NAMES),
            program=f"{rng.choice(PUBLIC_FOLDERS)}\\{rng.choice(TOOL_EXES)}")
        access_span = rng.uniform(300, 900) if variant == "guess" else rng.uniform(180, 540)
        recon_span, persist_span = rng.uniform(60, 240), rng.uniform(40, 180)
        entities = frozenset(users | {server.name})
        valid = "T1078.002" if client.ad_domain else "T1078.003"
        recon_techniques = ("T1133", "T1021.001", valid, *(COMMANDS[c][1] for c in commands))
        access_technique = "T1110.003" if variant == "spray" else "T1110.001"
        persist_techniques = ("T1136.001", "T1098") if persistence == "account" else ("T1105", "T1543.003")
        if tier == 1:
            spans = [access_span, rng.uniform(30, 150), recon_span]
            (at,), scale = _layout(rng, start, latest_end, [sum(spans)], [])
            stages = [PlannedStage(1, at, "Password guessing, then a Remote Desktop sign-in",
                                   (access_technique, "T1133", "T1021.001", valid, "T1033"), entities,
                                   partial(_single, a, spans, scale))]
        else:
            gaps = [rng.uniform(240, 1500), rng.uniform(240, 1800)]
            times, scale = _layout(rng, start, latest_end, [access_span, recon_span, persist_span], gaps)
            stages = [
                PlannedStage(1, times[0], "Password guessing", (access_technique,), entities,
                             partial(_stage1, a, access_span, scale)),
                PlannedStage(2, times[1], "Remote Desktop sign-in and discovery", recon_techniques, entities,
                             partial(_stage2, a, recon_span, scale)),
                PlannedStage(3, times[2], "A way back in", persist_techniques, entities,
                             partial(_stage3, a, persist_span, scale, times[1])),
            ]
        techniques = list(dict.fromkeys(t for s in stages for t in s.techniques))
        truth = IncidentTruth(
            family_id=self.family_id, title="Password guessing broke into an internet-facing server",
            expected_verdict="malicious", client=client.key, users=set(users), hosts={server.name},
            external={ip}, initial_access="T1133", techniques=techniques, explanation=_explain(a, tier),
            ideal_response=_respond(a), hints=list(HINTS))
        intel = [attacker_intel(ip, "ip", rng, "Reported for Remote Desktop password guessing against internet-"
                                "facing servers.", ("rdp", "brute-force"), seen_before=start.date())]
        return IncidentPlan(incident_id, self.family_id, False, client.key, tier, 0, start, latest_end, stages,
                            truth, intel)

    def _twin(self, world: World, rng: Random, client: Client, start: datetime, latest_end: datetime, tier: int,
              incident_id: str) -> IncidentPlan:
        server = world.host(SERVERS[client.key])
        tech = rng.choice([p for p in world.msp.people if p.role == "msp_tech"])
        e = _Errand(client=client, server=server, tech=tech, domain=client.ad_domain or server.name, start=start,
                    misses=rng.randint(1, 3), consoles=rng.randint(1, 3),
                    update=client.key in UPDATES and rng.random() < 0.6)
        access_span, admin_span, off_span = rng.uniform(20, 180), rng.uniform(60, 300), rng.uniform(30, 150)
        entities = frozenset({tech.id, server.name})
        if tier == 1:
            spans = [access_span, rng.uniform(20, 90), rng.uniform(20, 90)]
            (at,), scale = _layout(rng, start, latest_end, [sum(spans)], [])
            stages = [PlannedStage(1, at, "A technician's direct Remote Desktop session", (), entities,
                                   partial(_errand1, e, spans, scale))]
        else:
            gaps = [rng.uniform(240, 1500), rng.uniform(240, 1800)]
            times, scale = _layout(rng, start, latest_end, [access_span, admin_span, off_span], gaps)
            stages = [
                PlannedStage(1, times[0], "Signs in over Remote Desktop", (), entities,
                             partial(_twin_stage1, e, access_span, scale)),
                PlannedStage(2, times[1], "Works on the server", (), entities,
                             partial(_twin_stage2, e, admin_span, scale)),
                PlannedStage(3, times[2], "Signs off", (), entities,
                             partial(_twin_stage3, e, off_span, scale, times[0])),
            ]
        truth = IncidentTruth(
            family_id=self.family_id, title="A technician's direct Remote Desktop session",
            expected_verdict="benign", client=client.key, users={tech.id}, hosts={server.name}, external=set(),
            techniques=[], explanation=_explain_twin(e), ideal_response=[
                f"Confirm with {client.name} and Ridgeline that {tech.display_name} was working on {server.name}",
                "Close the alert as a benign true positive, and note that this technician reaches the server "
                "directly rather than through the VPN"],
            hints=list(HINTS))
        intel = [attacker_intel(world.msp.egress_ip, "ip", rng, f"{world.msp.name}, the managed-services provider.",
                                ("msp",), seen_before=start.date()),
                 attacker_intel(tech.home_ip, "ip", rng, "A residential broadband address.", ("residential",),
                                seen_before=start.date())]
        return IncidentPlan(incident_id, self.family_id, True, client.key, tier, 0, start, latest_end, stages,
                            truth, intel)


def _pick_commands(rng: Random, pool: tuple[str, ...]) -> tuple[str, ...]:
    count = rng.randint(3, min(5, len(pool)))
    return tuple(rng.sample(pool, count))


def _spray_tries(rng: Random, client: Client, people: list[Person], victim: Person) -> tuple[tuple[str, str, str]]:
    sams = [p.sam for p in people if p.id != victim.id]
    reals = rng.sample(sams, rng.randint(14, 20))
    fakes = [n for n in rng.sample(FAKE_NAMES, rng.randint(2, 4)) if n not in {p.sam for p in client.people}]
    tries = [(name, BAD_PASSWORD, WRONG_PASSWORD) for name in reals]
    tries += [(name, BAD_PASSWORD, NO_SUCH_USER) for name in fakes]
    rng.shuffle(tries)
    return tuple(tries)


def _explain(a: _Attack, tier: int) -> str:
    who = a.account if a.person_id is None else a.account
    if a.variant == "spray":
        how = (f"One address, {a.ip}, tried a password against many IRONVALE accounts on {a.server.name}, one try "
               f"each to stay under the lockout, until {who}'s worked.")
    else:
        how = (f"One address, {a.ip}, guessed the local {who} password on {a.server.name} over and over — the local "
               "account has no lockout — until one worked.")
    then = (f" It then signed in over Remote Desktop straight from {a.ip} and looked the server over.")
    if tier == 1:
        return how + then
    if a.persistence == "account":
        tail = f" It created a local account {a.new_account!r} and put it in the Administrators group to keep access."
    else:
        tail = (f" It dropped {a.program} into a public folder and installed it as the service {a.service_name!r}, "
                "set to start with Windows.")
    return how + then + tail


def _respond(a: _Attack) -> list[str]:
    steps = [f"Block {a.ip} at the firewall and take {a.server.name}'s Remote Desktop off the public internet; reach "
             "it through the VPN instead",
             f"Reset the {a.account} password on {a.server.name} and review what the session touched"]
    if a.persistence == "account":
        steps.append(f"Remove the local account {a.new_account!r} it created")
    else:
        steps.append(f"Remove the service {a.service_name!r} and the program it runs")
    return steps


def _explain_twin(e: _Errand) -> str:
    text = (f"{e.tech.display_name}, a Ridgeline technician, signed in to {e.server.name} over Remote Desktop "
            f"straight from the internet rather than through the SSL VPN, with a few password misses first.")
    if e.update:
        text += " They installed the server's application update."
    return text
