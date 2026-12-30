"""A stand-in incident family for the engine's tests. It is not scenario content: each stage runs an ordinary
Windows command on the victim's computer. Each option breaks one rule of the family contract."""
from __future__ import annotations

import random
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from random import Random

from siemsim.actions.network import ips_hit
from siemsim.actions.process import process_start
from siemsim.engine.attack import attacker_intel
from siemsim.engine.family import IncidentPlan, IncidentTruth, IntelEntry, PlannedStage, StageContext, staff
from siemsim.formats.event import EventGroup
from siemsim.world.addresses import external_ip, geolocate
from siemsim.world.model import Client, Host, Person, World

COMMANDS = ((r"C:\Windows\System32\whoami.exe", "whoami.exe /all"),
            (r"C:\Windows\System32\net.exe", 'net.exe group "Domain Admins" /domain'),
            (r"C:\Windows\System32\nltest.exe", "nltest.exe /dclist:"))
UNSEEDED = random.Random()  # what a nondeterministic family draws from
LEAVER = "nonprofit-0006"  # left the nonprofit on 2026-12-06, before the contract's first start


@dataclass(frozen=True)
class DummyFamily:
    family_id: str = "dummy_family"
    tiers: frozenset[int] = frozenset({1, 2})
    client: str | None = None  # plan only at this client
    leak: bool = False  # writes its family id into a command line
    word: str | None = None  # writes this word into a command line
    one_source: bool = False  # a stage's events all come from one source
    whole_seconds: bool = False  # events fall on whole seconds
    extra_tier1_stage: bool = False  # tier 1 gets two stages
    short_tier2: bool = False  # tier 2 gets two stages
    no_keys: bool = False  # stages record no key event
    stray_key: bool = False  # marks a key event it doesn't emit
    no_events: bool = False  # the last stage emits nothing
    invalid_event: bool = False  # breaks an event's XML
    late_events: bool = False  # the last stage's events run past latest_end
    wrong_verdict: bool = False
    outsider: bool = False  # names a user from another client
    msp_user: bool = False  # names an MSP technician, who acts at every client
    leaver: bool = False  # names someone who has left
    quiet_host: bool = False  # names a host that logs no endpoint events
    extra_entity: bool = False  # a stage names a host the truth doesn't
    technique: str = "T1033"  # any other value breaks the technique rule
    same_victim: bool = False
    fixed_gaps: bool = False
    late: bool = False  # the last stage runs after latest_end
    same_time: bool = False  # two stages at the same moment
    two_hints: bool = False
    one_response: bool = False
    nondeterministic: bool = False
    wrong_id: bool = False  # reports another incident id
    foreign_event: bool = False  # the last stage writes on another client's computer
    ips: bool = False  # the last stage also trips the firewall's IPS (allowed: attack= is a FortiGate field name)
    mismatched_truth: bool = False  # the truth names another client than the plan
    bad_seq: bool = False  # two stages share a number
    nobody: bool = False  # the truth names no one and nothing
    ghost: bool = False  # names a user and a host the world doesn't have
    bad_intel: bool = False  # an Intel entry of an unknown kind
    # not rule breakers: shapes the runner's tests need
    span: bool = False  # each stage runs its command again every two minutes for ten minutes
    intel: bool = False  # an Intel entry for an outside address
    slow: bool = False  # stages ten minutes apart, however little time there is

    def plan(self, world: World, rng: Random, start: datetime, latest_end: datetime, tier: int, twin: bool,
             incident_id: str) -> IncidentPlan:
        pick = UNSEEDED if self.nondeterministic else rng
        clients = [world.client(self.client)] if self.client else list(world.clients)
        client = clients[0] if self.same_victim else pick.choice(clients)
        people = [p for p in staff(client, start, latest_end)
                  if p.workstation and world.host(p.workstation).logs_endpoint]
        person = people[0] if self.same_victim else pick.choice(people)
        workstation = world.host(person.workstation)
        servers = [h for h in client.hosts if h.kind in ("server", "dc") and h.logs_endpoint] or [workstation]
        count = 1 if tier == 1 else 3
        count += self.extra_tier1_stage and tier == 1
        count -= self.short_tier2 and tier == 2
        hosts = [workstation, workstation, rng.choice(servers)][:count]
        entities = [frozenset({person.id, h.name}) for h in hosts]
        named, extra_hosts = {person.id}, set()
        if self.outsider:
            named.add(next(p.id for p in world.all_people() if p.client not in (client.key, world.msp.key)))
            extra_hosts.add(next(h.name for h in world.all_hosts() if h.client != client.key and h.logs_endpoint))
        if self.msp_user:
            named.add(next(p.id for p in world.msp.people if p.role == "msp_tech"))
        if self.leaver:
            named.add(LEAVER)
        if self.ghost:
            named.add(f"{client.key}-9999")
            extra_hosts.add("GHOST-WS01")
        if self.quiet_host:
            extra_hosts.add(next(h.name for h in client.hosts if not h.logs_endpoint))
        entities[0] |= named | extra_hosts
        if self.extra_entity:
            entities[0] |= {next(h.name for h in world.all_hosts() if h.name not in {x.name for x in hosts})}
        if self.nobody:
            named, hosts_named, entities = set(), set(), [frozenset()] * count
        else:
            hosts_named = {h.name for h in hosts} | extra_hosts
        writes_on = list(hosts)
        if self.foreign_event:
            writes_on[-1] = next(h for h in world.all_hosts() if h.client != client.key and h.logs_endpoint)
        stages = [PlannedStage(1 if self.bad_seq and n == 2 else n, at, f"command {n}", ("T1033",), entities[n - 1],
                               self._emit(client, host, person, *COMMANDS[n - 1], last=n == count))
                  for n, (at, host) in enumerate(zip(self._times(rng, start, latest_end, count), writes_on), 1)]
        verdict = "benign" if twin != self.wrong_verdict else "malicious"
        truth = IncidentTruth(
            family_id=self.family_id, title="Discovery commands on a workstation", expected_verdict=verdict,
            client=next(c.key for c in world.clients if c.key != client.key) if self.mismatched_truth else client.key,
            users=named, hosts=hosts_named,
            techniques=[self.technique],
            explanation="A user ran directory discovery commands.",
            ideal_response=["Ask the user about the commands"] if self.one_response else
            ["Ask the user about the commands", "Review the account's other activity"],
            hints=["Who ran it?", "Is it normal for them?"] if self.two_hints else
            ["Who ran it?", "Is it normal for them?", "What ran next?"] if tier == 1 else [])
        intel = [IntelEntry("login-portal.example", "url", "malicious", "Phishing.", (), None, None)] \
            if self.bad_intel else []
        if self.intel:
            intel.append(attacker_intel(external_ip(rng), "ip", rng, "Seen scanning.", ("scanner",),
                                        seen_before=start.date()))
        return IncidentPlan("inc-other" if self.wrong_id else incident_id, self.family_id, twin, client.key, tier,
                            0, start, latest_end, stages, truth, intel)

    def _times(self, rng: Random, start: datetime, latest_end: datetime, count: int) -> list[datetime]:
        room = (latest_end - start).total_seconds() - 60
        if self.fixed_gaps or self.slow:
            step = 600 if self.slow else 60
            times = [start + timedelta(seconds=30.5 + step * i + rng.uniform(0, self.slow)) for i in range(count)]
        else:
            first = rng.uniform(0, min(60, room / 4))
            times = [start + timedelta(seconds=s) for s in [first, *sorted(rng.uniform(first, room)
                                                                          for _ in range(count - 1))]]
        if self.same_time and count > 1:
            times[1] = times[0]
        if self.late:
            times[-1] = latest_end + timedelta(minutes=1)
        return times

    def _emit(self, client: Client, host: Host, person: Person, image: str, command: str, last: bool):
        if self.leak:
            command += f" {self.family_id}"
        if self.word:
            command += f" {self.word}"

        def emit(sc: StageContext, at: datetime) -> list[EventGroup]:
            ctx = sc.action
            if self.whole_seconds:
                ctx.times = lambda when, n: [when.replace(microsecond=0) + timedelta(seconds=i) for i in range(n)]
            if self.no_events and last:
                return []
            if self.late_events and last:
                at += timedelta(hours=2)  # every incident's latest_end is less than two hours after its start
            parent = ctx.procs.session_root(host, ctx.windows_user(person), ctx.local_day(at))
            group, _ = process_start(ctx, host, parent, image, command, at)
            if self.one_source:
                group = EventGroup(group.events[1:])
            if self.invalid_event:
                first, *rest = group.events
                group = EventGroup((replace(first, raw=first.raw.replace("</Event>", "")), *rest))
            groups = [group]
            if self.ips and last:
                ip = external_ip(ctx.rng)
                groups.append(ips_hit(ctx, client, ip, geolocate(ip)[0], None, 443, "Nmap.Script.Scanner", at))
            if self.span:
                for k in range(1, 6):
                    groups.append(process_start(ctx, host, parent, image, command, at + timedelta(minutes=2 * k))[0])
                sc.key(groups[-1].events[-1], f"{image} ran again on {host.name}")
            if not self.no_keys:
                sc.key(group.events[-1], f"{image} ran on {host.name}")
            if self.stray_key:
                stray, _ = process_start(ctx, host, parent, image, command, at + timedelta(seconds=5))
                sc.key(stray.events[-1], "a command that was never sent")
            return groups
        return emit
