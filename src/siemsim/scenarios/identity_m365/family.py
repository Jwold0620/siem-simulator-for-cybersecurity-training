"""identity_m365: a Microsoft 365 account taken over, and its twin, an approved forward to an outside firm. See
brief.md for the stages, their variants and what each should trip."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from random import Random

from siemsim.actions.cloud import EDGE_USER_AGENT, cloud_signin, m365_operation
from siemsim.actions.context import ActionContext
from siemsim.activity.people import DOCUMENTS, MFA, workdays
from siemsim.engine.attack import attacker_intel, attacker_ip, known_addresses, lookalike_domain
from siemsim.engine.family import IncidentPlan, IncidentTruth, IntelEntry, PlannedStage, StageContext, staff
from siemsim.formats.entra import MFA_DENIED
from siemsim.formats.event import Event, EventGroup
from siemsim.world.addresses import geolocate
from siemsim.world.model import Client, Person, World

INITIAL_ACCESS = "T1078.004"
ACCESS_TECHNIQUES = {"spray": ("T1110.003", INITIAL_ACCESS), "fatigue": ("T1621", INITIAL_ACCESS),
                     "token": ("T1539", "T1550.004", INITIAL_ACCESS)}
MAILBOX_TECHNIQUES = {"forward": ("T1114.003",), "forward_and_hide": ("T1114.003", "T1564.008"),
                      "mailbox": ("T1114.003",)}
COLLECTION_TECHNIQUES = ("T1213.002",)
ACCESS_NAMES = {"spray": "Password spray", "fatigue": "MFA prompts until one is approved",
                "token": "A stolen session"}
MAILBOX_NAMES = {"forward": "Forwarding rule", "forward_and_hide": "Forwarding and hiding rules",
                 "mailbox": "Mailbox forwarding"}

# The attacker's tools and browser. Windows browsers, so the audit records' Platform reads as everyone's does.
SPRAY_AGENTS = ("python-requests/2.32.3", "Go-http-client/1.1", "fasthttp", "BAV2ROPC")
SPRAY_APPS = ("Microsoft Azure PowerShell", "Microsoft Office", "Office 365 Exchange Online")
BROWSERS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 "
    "Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 "
    "Safari/537.36",
)
WEB_APPS = ("OfficeHome", "One Outlook Web")
MAILBOXES = ("accounts", "billing", "ap", "finance", "{first}", "{first}.{last}")
JUNK_NAMES = (".", "..", "...", "a", "RSS Sync", "Archive")
FORWARD_SETTINGS = ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
BEC_WORDS = "invoice;payment;wire;remittance;bank details"
HIDE_WORDS = "password;sign-in;suspicious;phishing;compromised"
HIDE_FOLDERS = ("RSS Feeds", "Conversation History", "RSS Subscriptions")
MARGIN = 30.0  # seconds kept clear before latest_end
HINTS = ["Compare the sign-in just before the rule with this person's other sign-ins this week: the same address, "
         "the same device?",
         "Look up where the rule sends mail. Whose domain is it, and how long has it been around?",
         "Read the rule itself: which mail does it send on, what is it called, and does it hide anything?"]


@dataclass(frozen=True)
class Firm:
    departments: tuple[str, ...]  # who deals with it
    name: str
    domain: str
    mailbox: str
    kind: str
    mail: str  # what it gets sent
    words: tuple[str, ...]  # what the forward rule looks for in the subject
    rule: str


# Made-up outside firms, one for each client.
FIRMS = {
    "dental": Firm(("Front Office",), "Pelham Dental Billing", "pelham-dentalbilling.com", "claims", "billing service",
                   "insurance remittances", ("Remittance", "Explanation of Benefits"),
                   "Remittances to Pelham billing"),
    "law": Firm(("Accounting", "Administration"), "Hollis Ward CPA", "hollisward-cpa.com", "statements",
                "accounting firm", "bank and trust account statements", ("Statement", "Trust Account"),
                "Statements to Hollis Ward"),
    "nonprofit": Firm(("Finance and Operations", "Development"), "Brightwell Bookkeeping", "brightwell-books.org",
                      "receipts", "bookkeeper", "donation receipts", ("Donation Receipt", "Gift Acknowledgment"),
                      "Receipts to Brightwell"),
    "mfg": Firm(("Finance", "Purchasing"), "Corwin Freight Audit", "corwin-freightaudit.com", "invoices",
                "freight audit service", "freight invoices", ("Freight Invoice", "Bill of Lading"),
                "Freight bills to Corwin"),
}


@dataclass(frozen=True)
class _Attack:
    """Everything the real incident's stages share, chosen when it is planned."""
    client: Client
    victim: Person
    access: str
    mailbox: str
    collection: str
    ip: str
    country: str
    city: str
    browser: str
    sprayed: tuple[Person, ...]
    spray_agent: str
    spray_app: str
    web_app: str
    refusals: int
    address: str
    setting: str
    bec: bool
    rule_name: str
    hide_name: str
    hide_condition: tuple[str, str]
    hide_folder: str
    downloads: int


@dataclass(frozen=True)
class _Errand:
    """Everything the twin's stages share."""
    client: Client
    victim: Person
    firm: Firm
    phone_away: bool
    refusals: int
    operation: str
    setting: str
    downloads: int


def _layout(rng: Random, start: datetime, latest_end: datetime, spans: list[float],
            gaps: list[float]) -> tuple[list[datetime], float]:
    """Each stage's time, and the scale its own spans shrink by: a lead before the first stage, each stage's span and
    the gap after it, compressed together when the window is short."""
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


def _signin(ctx: ActionContext, person: Person, at: datetime, ip: str, **kwargs) -> Event:
    country, city = geolocate(ip)
    return cloud_signin(ctx, person, at, ip, country, city, **kwargs).events[0]


def _audit(ctx: ActionContext, person: Person, at: datetime, operation: str, workload: str, ip: str,
           extra: dict) -> Event:
    return m365_operation(ctx, person, at, operation, workload, ip, extra).events[0]


def _file(client: Client, person: Person, workload: str, document: str, user_agent: str) -> dict:
    """A file's audit fields, as the baseline writes them."""
    tenant = client.domain.split(".")[0]
    if workload == "OneDrive":
        site = f"https://{tenant}-my.sharepoint.com/personal/{person.upn.replace('@', '_').replace('.', '_')}"
        folder = "Documents"
    else:
        site, folder = f"https://{tenant}.sharepoint.com/sites/{person.department.replace(' ', '')}", "Shared Documents"
    return {"ObjectId": f"{site}/{folder}/{document}", "SiteUrl": f"{site}/", "SourceFileName": document,
            "SourceFileExtension": document.rsplit(".", 1)[1], "SourceRelativeUrl": folder, "ItemType": "File",
            "EventSource": "SharePoint", "UserAgent": user_agent, "Platform": "WinDesktop"}


def _documents(rng: Random, client: Client, count: int) -> list[str]:
    names = DOCUMENTS.get(client.key, ("Meeting Notes", "Budget", "Report", "Schedule"))
    out: dict[str, None] = {}
    while len(out) < count:
        out[f"{rng.choice(names)} {rng.randint(1000, 9999)}.{rng.choice(('docx', 'xlsx', 'pdf', 'pptx'))}"] = None
    return list(out)


def _rule(person: Person, client: Client, name: str, parameters: list[tuple[str, str]]) -> dict:
    """An inbox rule's audit fields, for New-InboxRule and Set-InboxRule."""
    pairs = [("AlwaysDeleteOutlookRulesBlob", "False"), ("Force", "False"), ("Name", name), *parameters]
    return {"ObjectId": f"{person.upn}\\{name}", "Parameters": [{"Name": k, "Value": v} for k, v in pairs],
            "ExternalAccess": False, "OrganizationName": f"{client.domain.split('.')[0]}.onmicrosoft.com"}


# --- the real thing --------------------------------------------------------------------------------------------

def _access(a: _Attack, sc: StageContext, at: datetime, span: float, look: float | None) -> list[Event]:
    """Stage 1's sign-ins over `span` seconds, then, `look` seconds later, a file opened in the victim's OneDrive."""
    ctx, rng, victim = sc.action, sc.action.rng, a.victim
    events: list[Event] = []
    if a.access == "spray":
        order = list(a.sprayed)
        rng.shuffle(order)
        order.insert(rng.randint(1, len(order)), victim)
        offsets = sorted(rng.uniform(0, span) for _ in order)
        for person, offset in zip(order, offsets):
            events.append(_signin(ctx, person, _after(at, offset), a.ip, app=a.spray_app, success=person is victim,
                                  user_agent=a.spray_agent))
        failed = [e for e, p in zip(events, order) if p is not victim]
        sc.key(failed[0], f"The first of {len(failed)} wrong-password sign-ins from {a.ip}, one for each account")
        sc.key(events[order.index(victim)], f"The same password works for {victim.display_name}, with no second "
                                            "factor asked for")
        events.append(_signin(ctx, victim, _after(at, span + rng.uniform(5, 20)), a.ip, app="OfficeHome",
                              user_agent=a.browser))
    elif a.access == "fatigue":
        offsets = sorted(rng.uniform(0, span * 0.9) for _ in range(a.refusals))
        refused = [_signin(ctx, victim, _after(at, offset), a.ip, app=a.web_app, success=False,
                           error_code=MFA_DENIED, mfa=MFA, user_agent=a.browser) for offset in offsets]
        approved = _signin(ctx, victim, _after(at, span), a.ip, app=a.web_app, mfa=MFA, user_agent=a.browser)
        events += [*refused, approved]
        sc.key(refused[0], f"The first of {len(refused)} MFA prompts {victim.display_name} refuses, from {a.ip}")
        sc.key(approved, "The prompt that gets approved")
    else:
        signin = _signin(ctx, victim, _after(at, span * rng.uniform(0.1, 0.5)), a.ip, app=a.web_app, mfa=MFA,
                         user_agent=a.browser)
        events.append(signin)
        sc.key(signin, f"A sign-in with {victim.display_name}'s usual browser and a completed MFA, from {a.ip}")
    if look is not None:
        document = _documents(rng, a.client, 1)[0]
        opened = _audit(ctx, victim, _after(at, span + look), "FileAccessed", "OneDrive", a.ip,
                        _file(a.client, victim, "OneDrive", document, a.browser))
        events.append(opened)
        sc.key(opened, f"{document} opened in {victim.display_name}'s OneDrive from {a.ip}")
    return events


def _mail(a: _Attack, sc: StageContext, at: datetime, span: float) -> list[Event]:
    """Stage 2: an Outlook on the web sign-in, then the rules or the mailbox forwarding, within `span` seconds."""
    ctx, rng, victim = sc.action, sc.action.rng, a.victim
    events = [_signin(ctx, victim, _after(at, rng.uniform(0, 3)), a.ip, app="One Outlook Web", interactive=False,
                      user_agent=a.browser)]
    when = _after(at, span * rng.uniform(0.3, 0.6))
    if a.mailbox == "mailbox":
        forward = _audit(ctx, victim, when, "Set-Mailbox", "Exchange", a.ip, {
            "ObjectId": victim.upn, "Parameters": [
                {"Name": "Identity", "Value": victim.upn},
                {"Name": "ForwardingSmtpAddress", "Value": f"smtp:{a.address}"},
                {"Name": "DeliverToMailboxAndForward", "Value": "True"}],
            "ExternalAccess": False, "OrganizationName": f"{a.client.domain.split('.')[0]}.onmicrosoft.com"})
        events.append(forward)
        sc.key(forward, f"{victim.display_name}'s mailbox set to forward everything to {a.address}, keeping a copy")
        return events
    words = [("SubjectOrBodyContainsWords", BEC_WORDS)] if a.bec else []
    forward = _audit(ctx, victim, when, "New-InboxRule", "Exchange", a.ip, _rule(
        victim, a.client, a.rule_name, [(a.setting, a.address), *words, ("StopProcessingRules", "True")]))
    events.append(forward)
    sc.key(forward, f"An inbox rule named {a.rule_name!r} sends {'mail about payments' if a.bec else 'all mail'} "
                    f"to {a.address}")
    if a.mailbox == "forward_and_hide":
        hide = _audit(ctx, victim, _after(at, span), "New-InboxRule", "Exchange", a.ip, _rule(
            victim, a.client, a.hide_name, [a.hide_condition, ("MoveToFolder", a.hide_folder), ("MarkAsRead", "True"),
                                            ("StopProcessingRules", "True")]))
        events.append(hide)
        sc.key(hide, f"A second rule moves {_hidden(a)} to {a.hide_folder}, marked read")
    return events


def _hidden(a: _Attack) -> str:
    if a.hide_condition[0] == "FromAddressContainsWords":
        return "the MSP's mail"
    return "mail about passwords and sign-ins"


def _collect(a: _Attack, sc: StageContext, at: datetime, span: float) -> list[Event]:
    """Stage 3: a SharePoint sign-in, then a batch of downloads over `span` seconds."""
    ctx, rng, victim = sc.action, sc.action.rng, a.victim
    events = [_signin(ctx, victim, _after(at, rng.uniform(0, 3)), a.ip, app="Office 365 SharePoint Online",
                      interactive=False, user_agent=a.browser)]
    workload = "OneDrive" if a.collection == "onedrive" else "SharePoint"
    offsets = sorted(rng.uniform(span * 0.05, span) for _ in range(a.downloads))
    downloads = [_audit(ctx, victim, _after(at, offset), "FileDownloaded", workload, a.ip,
                        _file(a.client, victim, workload, document, a.browser))
                 for offset, document in zip(offsets, _documents(rng, a.client, a.downloads))]
    events += downloads
    where = f"{victim.display_name}'s OneDrive" if workload == "OneDrive" else f"the {victim.department} site"
    sc.key(downloads[0], f"The first of {len(downloads)} downloads from {where}, from {a.ip}")
    sc.key(downloads[-1], "The last download")
    return events


def _groups(events: list[Event]) -> list[EventGroup]:
    return [EventGroup((e,)) for e in sorted(events, key=lambda e: e.time)]


def _stage1(a, spans, scale, sc, at):
    return _groups(_access(a, sc, at, spans[0] * scale, spans[1] * scale))


def _stage2(a, span, scale, sc, at):
    return _groups(_mail(a, sc, at, span * scale))


def _stage3(a, span, scale, sc, at):
    return _groups(_collect(a, sc, at, span * scale))


def _single(a, spans, scale, sc, at):
    """Tier 1: the access, then the mailbox, in one stage."""
    access, gap, mail = (s * scale for s in spans)
    return _groups(_access(a, sc, at, access, None) + _mail(a, sc, _after(at, access + gap), mail))


# --- the twin --------------------------------------------------------------------------------------------------

def _whereabouts(ctx: ActionContext, e: _Errand, at: datetime) -> tuple[str, bool]:
    """The person's address at `at`, as their own day has it, and whether a browser sign-in there asks for MFA: in
    the office during their workday the office's address and no prompt; working from home or travelling that day,
    that day's address; otherwise home."""
    day = next((w for w in workdays(ctx, e.client, ctx.local_day(at)) if w.person.id == e.victim.id), None)
    if day is None:
        return e.victim.home_ip, True
    if day.mode == "office":
        return (day.ip, False) if day.plan.arrive <= at <= day.plan.leave else (e.victim.home_ip, True)
    return day.ip, True


def _sign_in_as_usual(e: _Errand, sc: StageContext, at: datetime, span: float) -> tuple[list[Event], str]:
    ctx, rng, person = sc.action, sc.action.rng, e.victim
    ip, prompts = _whereabouts(ctx, e, at)
    events: list[Event] = []
    if e.phone_away:
        offsets = sorted(rng.uniform(0, span * 0.8) for _ in range(e.refusals))
        refused = [_signin(ctx, person, _after(at, offset), ip, app="One Outlook Web", success=False,
                           error_code=MFA_DENIED, mfa=MFA) for offset in offsets]
        approved = _signin(ctx, person, _after(at, span), ip, app="One Outlook Web", mfa=MFA)
        events += [*refused, approved]
        sc.key(refused[0], f"{len(refused)} MFA prompts go unanswered, from {person.display_name}'s own address and "
                           "laptop")
        sc.key(approved, "Approved from the same place and device")
    else:
        signin = _signin(ctx, person, _after(at, span * rng.uniform(0, 0.3)), ip, app="One Outlook Web",
                         mfa=MFA if prompts else None)
        events.append(signin)
        sc.key(signin, f"{person.display_name} signs in from their own address on their usual laptop")
    return events, ip


def _forward(e: _Errand, sc: StageContext, at: datetime, ip: str) -> Event:
    condition = ("SubjectContainsWords", ";".join(e.firm.words))
    target = (e.setting, f"{e.firm.mailbox}@{e.firm.domain}")
    if e.operation == "Set-InboxRule":  # the firm's rule was there already: it gets the firm's new address
        parameters = [("Identity", f"{e.victim.upn}\\{e.firm.rule}"), condition, target]
    else:
        parameters = [condition, target, ("StopProcessingRules", "False")]
    rule = _audit(sc.action, e.victim, at, e.operation, "Exchange", ip, _rule(e.victim, e.client, e.firm.rule,
                                                                              parameters))
    sc.key(rule, f"A rule named {e.firm.rule!r} sends only mail with {' or '.join(e.firm.words)} in the subject to "
                 f"{e.firm.name}")
    return rule


def _errand1(e, spans, scale, sc, at):
    signins, ip = _sign_in_as_usual(e, sc, at, spans[0] * scale)
    document = _documents(sc.action.rng, e.client, 1)[0]
    edited = _audit(sc.action, e.victim, _after(at, (spans[0] + spans[1]) * scale), sc.action.rng.choice(
        ("FileAccessed", "FileModified")), "SharePoint", ip, _file(e.client, e.victim, "SharePoint", document,
                                                                   EDGE_USER_AGENT))
    return _groups([*signins, edited])


def _errand2(e, span, scale, sc, at):
    ip, _ = _whereabouts(sc.action, e, at)
    rng = sc.action.rng
    signin = _signin(sc.action, e.victim, _after(at, rng.uniform(0, 3)), ip, app="One Outlook Web", interactive=False)
    return _groups([signin, _forward(e, sc, _after(at, span * scale * rng.uniform(0.4, 1.0)), ip)])


def _errand3(e, span, scale, sc, at):
    ctx, rng = sc.action, sc.action.rng
    ip, _ = _whereabouts(ctx, e, at)
    signin = _signin(ctx, e.victim, _after(at, rng.uniform(0, 3)), ip, app="Office 365 SharePoint Online",
                     interactive=False)
    offsets = sorted(rng.uniform(span * scale * 0.1, span * scale) for _ in range(e.downloads))
    downloads = [_audit(ctx, e.victim, _after(at, offset), "FileDownloaded", "SharePoint", ip,
                        _file(e.client, e.victim, "SharePoint", document, EDGE_USER_AGENT))
                 for offset, document in zip(offsets, _documents(rng, e.client, e.downloads))]
    sc.key(downloads[0], f"{len(downloads)} documents downloaded from the {e.victim.department} site, from the same "
                         "place")
    return _groups([signin, *downloads])


def _errand_single(e, spans, scale, sc, at):
    signins, ip = _sign_in_as_usual(e, sc, at, spans[0] * scale)
    return _groups([*signins, _forward(e, sc, _after(at, (spans[0] + spans[1]) * scale), ip)])


# --- planning --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class IdentityM365:
    family_id: str = "identity_m365"
    tiers: frozenset[int] = frozenset({1, 2})

    def plan(self, world: World, rng: Random, start: datetime, latest_end: datetime, tier: int, twin: bool,
             incident_id: str) -> IncidentPlan:
        client = rng.choice(sorted(world.clients, key=lambda c: c.key))
        if twin:
            return self._twin(world, rng, client, start, latest_end, tier, incident_id)
        return self._real(world, rng, client, start, latest_end, tier, incident_id)

    def _real(self, world: World, rng: Random, client: Client, start: datetime, latest_end: datetime, tier: int,
              incident_id: str) -> IncidentPlan:
        people = staff(client, start, latest_end)
        victim = rng.choice([p for p in people if p.workstation])
        others = [p for p in people if p.id != victim.id]
        access = rng.choice(sorted(ACCESS_TECHNIQUES))
        mailbox = rng.choice(sorted(MAILBOX_TECHNIQUES))
        ip, country = attacker_ip(rng, avoid=known_addresses(world))
        domain = lookalike_domain(rng, client.domain)
        local = rng.choice(MAILBOXES).format(first=_plain(victim.first), last=_plain(victim.last))
        hide_name = rng.choice(JUNK_NAMES)
        a = _Attack(
            client=client, victim=victim, access=access, mailbox=mailbox,
            collection=rng.choice(("onedrive", "sharepoint")), ip=ip, country=country, city=geolocate(ip)[1],
            browser=EDGE_USER_AGENT if access == "token" else rng.choice(BROWSERS),
            sprayed=tuple(rng.sample(others, rng.randint(10, min(15, len(others))))) if access == "spray" else (),
            spray_agent=rng.choice(SPRAY_AGENTS), spray_app=rng.choice(SPRAY_APPS), web_app=rng.choice(WEB_APPS),
            refusals=rng.randint(3, 6), address=f"{local}@{domain}", setting=rng.choice(FORWARD_SETTINGS),
            bec=rng.random() < 0.5, rule_name=rng.choice([n for n in JUNK_NAMES if n != hide_name]),
            hide_name=hide_name,
            hide_condition=rng.choice((("FromAddressContainsWords", world.msp.domain),
                                       ("SubjectOrBodyContainsWords", HIDE_WORDS))),
            hide_folder=rng.choice(HIDE_FOLDERS), downloads=rng.randint(12, 40))
        access_span = {"spray": rng.uniform(180, 480), "fatigue": rng.uniform(120, 420),
                       "token": rng.uniform(30, 90)}[access]
        mail_span = rng.uniform(40, 190)
        entities = frozenset({victim.id})
        if tier == 1:
            spans = [access_span, rng.uniform(30, 180), mail_span]
            (at,), scale = _layout(rng, start, latest_end, [sum(spans)], [])
            techniques = (*ACCESS_TECHNIQUES[access], *MAILBOX_TECHNIQUES[mailbox])
            stages = [PlannedStage(1, at, f"{ACCESS_NAMES[access]}, then {MAILBOX_NAMES[mailbox].lower()}",
                                   techniques, entities, partial(_single, a, spans, scale))]
        else:
            first = [access_span, rng.uniform(40, 150)]
            spans, gaps = [sum(first), mail_span, rng.uniform(120, 420)], [rng.uniform(240, 1500),
                                                                           rng.uniform(240, 1800)]
            times, scale = _layout(rng, start, latest_end, spans, gaps)
            stages = [
                PlannedStage(1, times[0], ACCESS_NAMES[access], ACCESS_TECHNIQUES[access], entities,
                             partial(_stage1, a, first, scale)),
                PlannedStage(2, times[1], MAILBOX_NAMES[mailbox], MAILBOX_TECHNIQUES[mailbox], entities,
                             partial(_stage2, a, mail_span, scale)),
                PlannedStage(3, times[2], "Documents downloaded", COLLECTION_TECHNIQUES, entities,
                             partial(_stage3, a, spans[2], scale)),
            ]
        techniques = list(dict.fromkeys(t for s in stages for t in s.techniques))
        truth = IncidentTruth(
            family_id=self.family_id, title="A Microsoft 365 account taken over", expected_verdict="malicious",
            client=client.key, users={victim.id}, external={ip, domain}, initial_access=INITIAL_ACCESS,
            techniques=techniques, explanation=_explain(a, tier), ideal_response=_respond(a, tier), hints=list(HINTS))
        intel = [attacker_intel(ip, "ip", rng, *IP_REPORTS[access], seen_before=start.date()),
                 attacker_intel(domain, "domain", rng, "Registered a few weeks ago; receives mail forwarded out of "
                                "Microsoft 365 mailboxes.", ("lookalike", "newly-registered"),
                                seen_before=start.date())]
        return IncidentPlan(incident_id, self.family_id, False, client.key, tier, 0, start, latest_end, stages, truth,
                            intel)

    def _twin(self, world: World, rng: Random, client: Client, start: datetime, latest_end: datetime, tier: int,
              incident_id: str) -> IncidentPlan:
        firm = FIRMS[client.key]
        people = [p for p in staff(client, start, latest_end) if p.workstation]
        victim = rng.choice([p for p in people if p.department in firm.departments] or people)
        e = _Errand(client, victim, firm, phone_away=rng.random() < 0.4, refusals=rng.randint(3, 4),
                    operation=rng.choice(("New-InboxRule", "Set-InboxRule")), setting=rng.choice(("ForwardTo",
                                                                                                  "RedirectTo")),
                    downloads=rng.randint(2, 6))
        signin_span = rng.uniform(120, 360) if e.phone_away else rng.uniform(20, 60)
        entities = frozenset({victim.id})
        if tier == 1:
            spans = [signin_span, rng.uniform(30, 150)]
            (at,), scale = _layout(rng, start, latest_end, [sum(spans)], [])
            stages = [PlannedStage(1, at, f"Signs in and forwards to {firm.name}", (), entities,
                                   partial(_errand_single, e, spans, scale))]
        else:
            first = [signin_span, rng.uniform(40, 200)]
            spans, gaps = [sum(first), rng.uniform(20, 120), rng.uniform(60, 300)], [rng.uniform(240, 1500),
                                                                                   rng.uniform(240, 1800)]
            times, scale = _layout(rng, start, latest_end, spans, gaps)
            stages = [PlannedStage(1, times[0], "Signs in", (), entities, partial(_errand1, e, first, scale)),
                      PlannedStage(2, times[1], f"Forward to {firm.name}", (), entities,
                                   partial(_errand2, e, spans[1], scale)),
                      PlannedStage(3, times[2], "Downloads files", (), entities, partial(_errand3, e, spans[2], scale))]
        truth = IncidentTruth(
            family_id=self.family_id, title="An approved forward to an outside firm", expected_verdict="benign",
            client=client.key, users={victim.id}, external={firm.domain}, explanation=_explain_twin(e, tier),
            ideal_response=[f"Confirm with {client.name} that {firm.name} handles their {firm.mail} and expects this "
                            "forward",
                            "Close the alert as a benign true positive and note the approval, so the next analyst "
                            "doesn't chase it again"],
            hints=list(HINTS))
        intel = [IntelEntry(firm.domain, "domain", "clean", f"{firm.name}, a {firm.kind}: registered over ten years "
                            "ago, its mail hosted with Microsoft 365. No reports.", ("business",), None, None)]
        return IncidentPlan(incident_id, self.family_id, True, client.key, tier, 0, start, latest_end, stages, truth,
                            intel)


IP_REPORTS = {
    "spray": ("Reported for password spraying against Microsoft 365 tenants.", ("password-spray",)),
    "fatigue": ("Reported for sign-ins with stolen Microsoft 365 passwords and repeated MFA prompts.",
                ("credential-abuse", "mfa-fatigue")),
    "token": ("Reported as a phishing proxy that relays Microsoft 365 sign-ins and keeps their sessions.",
              ("aitm", "phishing")),
}


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _explain(a: _Attack, tier: int) -> str:
    victim, where = a.victim.display_name, f"{a.ip} ({a.country})"
    access = {
        "spray": f"From {where}, someone tried one password against {len(a.sprayed) + 1} of {a.client.name}'s "
                 f"accounts within minutes. It worked for {victim}, whose sign-in asked for no second factor.",
        "fatigue": f"Someone who already had {victim}'s password signed in from {where} and kept sending MFA "
                   f"prompts: {a.refusals} were refused before one was approved.",
        "token": f"{victim} signed in through a phishing proxy, which handed the session to {where}. The sign-in "
                 "shows their usual browser and a completed MFA; only the address and its country are wrong.",
    }[a.access]
    if a.mailbox == "mailbox":
        mail = (f"From the same address the mailbox was set to forward every message to {a.address}, a lookalike of "
                f"{a.client.domain}, keeping a copy so nothing goes missing.")
    else:
        what = "mail about invoices and payments" if a.bec else "all mail"
        mail = f"From the same address a rule forwards {what} to {a.address}, a lookalike of {a.client.domain}."
        if a.mailbox == "forward_and_hide":
            mail += f" A second rule moves {_hidden(a)} to {a.hide_folder}, marked read, so no warning reaches them."
    files = ""
    if tier > 1:
        where_from = f"{victim}'s OneDrive" if a.collection == "onedrive" else f"the {a.victim.department} site"
        files = f" Then {a.downloads} documents were downloaded from {where_from}."
    return f"{access} {mail}{files} The account is in someone else's hands."


def _respond(a: _Attack, tier: int) -> list[str]:
    victim = a.victim.display_name
    steps = [f"Revoke {victim}'s sessions, reset the password and check the MFA methods on the account",
             "Remove the mailbox forwarding" if a.mailbox == "mailbox" else
             "Remove the inbox rules" if a.mailbox == "forward_and_hide" else "Remove the inbox rule",
             f"Block {a.ip} and look for every other sign-in from it"]
    if a.access == "spray":
        steps.append("Check each sprayed account for a sign-in that worked, and require MFA for every sign-in")
    tell = f"Tell {a.client.name} which mail went to {a.address}"
    steps.append(f"{tell} and which documents were downloaded" if tier > 1 else tell)
    return steps


def _explain_twin(e: _Errand, tier: int) -> str:
    person, firm = e.victim.display_name, e.firm
    text = (f"{person} in {e.victim.department} set up a rule sending {firm.mail} to {firm.mailbox}@{firm.domain}, "
            f"the address of {firm.name}, the {firm.kind} {e.client.name} works with. It all came from {person}'s "
            "own address and usual laptop, with no sign-in from anywhere else, and the rule is narrow and plainly "
            "named.")
    if e.phone_away:
        text += (" The refused MFA prompts just before came from the same place and device: a phone that wasn't to "
                 "hand, not someone else's attempt.")
    if tier > 1:
        text += f" The {e.downloads} downloads afterwards came from there too."
    return text + " An approved forward, not an intrusion."
