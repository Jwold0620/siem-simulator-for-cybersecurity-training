"""identity_m365's own checks: what makes each detection fire, and what tells the twin from the real thing."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.actions.cloud import EDGE_USER_AGENT
from siemsim.actions.context import ProcessTable
from siemsim.activity.people import OUTLOOK_UA, workdays
from siemsim.engine import attack
from siemsim.engine.attack import known_addresses
from siemsim.engine.family import plan_incident, stage_context
from siemsim.engine.registry import get_family, load_builtin_families
from siemsim.formats.records import RecordCounter
from siemsim.scenarios.identity_m365.family import IdentityM365

START = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)  # 10:30 in Chicago
SPACING = timedelta(minutes=97)
FAMILY = IdentityM365()
SEEDS = range(40)
FORWARDS = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress")


class Played:
    def __init__(self, world, tz, seed, tier=2, twin=False, window=timedelta(minutes=75)):
        start = START + seed * SPACING
        self.plan = plan_incident(FAMILY, world, seed, start, start + window, tier, twin, f"inc-{seed:x}-0")
        records, procs = RecordCounter(), ProcessTable(world.seed)
        self.events, self.contexts, self.by_stage = [], [], []
        for stage in self.plan.stages:
            sc = stage_context(world, tz, records, procs, self.plan, stage)
            self.by_stage.append([e for g in stage.emit(sc, stage.at) for e in g.events])
            self.events += self.by_stage[-1]
            self.contexts.append(sc)
        self.client = world.client(self.plan.client)
        self.victim = next(p for p in self.client.people if p.id in self.plan.truth.users)

    @property
    def signins(self) -> list[dict]:
        return [json.loads(e.raw)["properties"] for e in self.events if e.sourcetype == "azure:monitor:aad"]

    @property
    def audits(self) -> list[dict]:
        return [json.loads(e.raw) for e in self.events if e.sourcetype == "o365:management:activity"]

    def forwards(self) -> list[tuple[str, str]]:
        """(operation, address) for each rule or mailbox setting that sends mail on."""
        out = []
        for record in self.audits:
            for parameter in record.get("Parameters", []):
                if parameter["Name"] in FORWARDS:
                    out.append((record["Operation"], parameter["Value"].removeprefix("smtp:")))
        return out

    def attacker(self) -> str:
        return next(x for x in self.plan.truth.external if x.count(".") == 3 and x.replace(".", "").isdigit())


def played(world, tz, *, twin=False, tiers=(1, 2)) -> list[Played]:
    return [Played(world, tz, seed, tier, twin) for tier in tiers for seed in SEEDS]


def code(signin: dict) -> int:
    return signin["status"]["errorCode"]


def test_registered_as_a_builtin_family():
    assert "identity_m365" in [f.family_id for f in load_builtin_families()]
    assert isinstance(get_family("identity_m365"), IdentityM365)


def test_spray_fails_ten_or_more_other_staff_then_gets_in_with_one_factor(world, tz):
    sprays = [p for p in played(world, tz) if "T1110.003" in p.plan.truth.techniques]
    assert sprays
    for p in sprays:
        failed = [s for s in p.signins if code(s) == 50126]
        users = {s["userPrincipalName"] for s in failed}
        assert {s["ipAddress"] for s in failed} == {p.attacker()}
        assert len(users) >= 10 and p.victim.upn not in users
        assert all(u.endswith("@" + p.client.domain) for u in users)
        got_in = [s for s in p.signins if code(s) == 0 and s["userPrincipalName"] == p.victim.upn]
        assert got_in and got_in[0]["ipAddress"] == p.attacker()
        assert got_in[0]["authenticationRequirement"] == "singleFactorAuthentication"
        assert got_in[0]["createdDateTime"] > min(s["createdDateTime"] for s in failed)


def test_fatigue_refuses_three_or_more_prompts_then_the_victim_approves(world, tz):
    fatigued = [p for p in played(world, tz) if "T1621" in p.plan.truth.techniques]
    assert fatigued
    for p in fatigued:
        refused = [s for s in p.signins if code(s) == 500121]
        assert len(refused) >= 3 and {s["ipAddress"] for s in refused} == {p.attacker()}
        assert {s["userPrincipalName"] for s in refused} == {p.victim.upn}
        approved = [s for s in p.signins if code(s) == 0 and s.get("mfaDetail")]
        assert approved and approved[0]["createdDateTime"] > max(s["createdDateTime"] for s in refused)
        assert approved[0]["ipAddress"] == p.attacker() and approved[0]["userAgent"] != EDGE_USER_AGENT


def test_a_stolen_session_carries_the_victims_own_browser(world, tz):
    """A phishing proxy relays the victim's browser: only the address and its country give it away."""
    stolen = [p for p in played(world, tz) if "T1550.004" in p.plan.truth.techniques]
    assert stolen
    for p in stolen:
        assert not [s for s in p.signins if code(s)]
        assert {s["userAgent"] for s in p.signins} == {EDGE_USER_AGENT}
        assert {s["ipAddress"] for s in p.signins} == {p.attacker()}


def test_every_real_incident_sends_mail_to_a_lookalike_from_the_attackers_address(world, tz):
    for p in played(world, tz):
        forwards = p.forwards()
        assert forwards, p.plan.truth.techniques
        for _, address in forwards:
            domain = address.rsplit("@", 1)[1]
            assert domain != p.client.domain and domain in p.plan.truth.external
        rules = [a for a in p.audits if a["Operation"] in ("New-InboxRule", "Set-Mailbox")]
        assert {a["ClientIP"] for a in rules} == {p.attacker()}
        assert {"T1114.003", "T1078.004"} <= set(p.plan.truth.techniques)
        assert p.plan.truth.initial_access == "T1078.004"


def test_each_variant_turns_up_across_seeds(world, tz):
    real = played(world, tz, tiers=(2,))
    techniques = [set(p.plan.truth.techniques) for p in real]
    for access in ("T1110.003", "T1621", "T1550.004"):
        assert any(access in t for t in techniques), access
    assert any("T1564.008" in t for t in techniques)  # forward and hide
    operations = [{a["Operation"] for a in p.audits} for p in real]
    assert any("Set-Mailbox" in ops for ops in operations)
    assert any("New-InboxRule" in ops and "T1564.008" not in t for ops, t in zip(operations, techniques))
    sites = [{a["SiteUrl"] for a in p.audits if a["Operation"] == "FileDownloaded"} for p in real]
    assert all(sites)
    assert any(all("-my.sharepoint.com/personal/" in s for s in urls) for urls in sites)  # the victim's OneDrive
    assert any(all("/sites/" in s for s in urls) for urls in sites)  # their department's site


def test_tier_2_downloads_a_batch_of_documents_from_the_attackers_address(world, tz):
    for p in played(world, tz, tiers=(2,)):
        downloads = [a for a in p.audits if a["Operation"] == "FileDownloaded"]
        assert 12 <= len(downloads) <= 40 and len({a["ObjectId"] for a in downloads}) == len(downloads)
        assert {a["ClientIP"] for a in downloads} == {p.attacker()}
        assert "T1213.002" in p.plan.truth.techniques


def test_writes_no_audit_operation_the_baseline_never_writes_except_the_mail_rules(world, tz):
    """UserLoggedIn or MailItemsAccessed only during incidents would point at them."""
    operations = {a["Operation"] for twin in (False, True) for p in played(world, tz, twin=twin) for a in p.audits}
    assert operations <= {"FileAccessed", "FileModified", "FileDownloaded", "New-InboxRule", "Set-InboxRule",
                          "Set-Mailbox"}


def test_the_attackers_address_is_nobodys_home_or_office(world, tz, monkeypatch):
    """Even when the draw lands on someone's home or an office, as it does for a few incidents in a thousand."""
    known = sorted(known_addresses(world))
    draws, draw = iter(known[:3]), attack.external_ip
    monkeypatch.setattr(attack, "external_ip", lambda rng, **kwargs: next(draws, None) or draw(rng, **kwargs))
    p = Played(world, tz, 0)
    assert p.attacker() not in known and next(draws, None) is None  # it drew all three and passed them by


def test_the_hiding_rule_moves_warnings_out_of_sight_unread(world, tz):
    hiding = [p for p in played(world, tz) if "T1564.008" in p.plan.truth.techniques]
    assert hiding
    for p in hiding:
        rules = [{x["Name"]: x["Value"] for x in a["Parameters"]} for a in p.audits if a["Operation"] == "New-InboxRule"]
        hide = [r for r in rules if "MoveToFolder" in r]
        assert len(rules) == 2 and len(hide) == 1 and not any(f in hide[0] for f in FORWARDS)
        assert hide[0]["MoveToFolder"] in ("RSS Feeds", "Conversation History", "RSS Subscriptions")
        assert hide[0]["MarkAsRead"] == "True"
        assert {"FromAddressContainsWords", "SubjectOrBodyContainsWords"} & set(hide[0])
        assert hide[0]["Name"] != next(r for r in rules if r is not hide[0])["Name"]


def test_the_twin_forwards_only_the_firms_mail_to_the_firm(world, tz):
    for p in played(world, tz, twin=True):
        clean = [e.indicator for e in p.plan.intel if e.kind == "domain" and e.verdict == "clean"]
        assert len(clean) == 1 and clean[0] in p.plan.truth.external
        forwards = p.forwards()
        assert forwards and {address.rsplit("@", 1)[1] for _, address in forwards} == set(clean)
        rules = [a for a in p.audits if a["Operation"] in ("New-InboxRule", "Set-InboxRule")]
        names = {x["Name"] for a in rules for x in a["Parameters"]}
        assert "SubjectContainsWords" in names or "FromAddressContainsWords" in names  # narrow, not all mail
        assert p.plan.truth.techniques == [] and p.plan.truth.initial_access is None


def test_the_twin_works_from_where_the_person_is_at_each_stage(world, tz):
    """At the office during their workday the office's address; working from home or travelling, that day's address;
    otherwise home."""
    places = set()
    for p in played(world, tz, twin=True):
        for stage, events, sc in zip(p.plan.stages, p.by_stage, p.contexts):
            ctx = sc.action
            day = {w.person.id: w for w in workdays(ctx, p.client, ctx.local_day(stage.at))}.get(p.victim.id)
            if day is None:
                expected = p.victim.home_ip
            elif day.mode == "office":
                expected = p.client.egress_ip if day.plan.arrive <= stage.at <= day.plan.leave else p.victim.home_ip
            else:
                expected = day.ip
            records = [json.loads(e.raw) for e in events]
            assert {r.get("properties", r).get("ipAddress", r.get("ClientIP")) for r in records} == {expected}
            places.add("office" if expected == p.client.egress_ip else "away")
        assert {s["userAgent"] for s in p.signins} <= {EDGE_USER_AGENT, OUTLOOK_UA}
    assert places == {"office", "away"}  # both turn up


def test_some_twins_refuse_mfa_prompts_then_approve_from_the_same_place(world, tz):
    twins = played(world, tz, twin=True)
    away = [p for p in twins if any(code(s) == 500121 for s in p.signins)]
    assert away and len(away) < len(twins)
    for p in away:
        refused = [s for s in p.signins if code(s) == 500121]
        approved = [s for s in p.signins if code(s) == 0 and s.get("mfaDetail")]
        assert len(refused) >= 3 and approved
        assert approved[0]["createdDateTime"] > max(s["createdDateTime"] for s in refused)
        assert {s["ipAddress"] for s in refused} == {approved[0]["ipAddress"]}


def test_hints_read_the_same_for_the_real_thing_and_the_twin(world, tz):
    """A hint that differed would answer the question it hints at."""
    hints = {tuple(p.plan.truth.hints) for twin in (False, True) for p in played(world, tz, twin=twin, tiers=(1,))}
    assert len(hints) == 1 and len(next(iter(hints))) == 3


def test_the_truth_explains_with_the_incidents_own_details(world, tz):
    for p in played(world, tz, tiers=(2,)):
        explanation = p.plan.truth.explanation
        assert p.attacker() in explanation and p.victim.display_name in explanation
        assert any(address in explanation for _, address in p.forwards())
    for p in played(world, tz, twin=True, tiers=(2,)):
        explanation = p.plan.truth.explanation
        firm = next(e.indicator for e in p.plan.intel if e.verdict == "clean")
        assert firm in explanation and p.victim.display_name in explanation


@pytest.mark.parametrize("twin", [False, True], ids=["real", "twin"])
def test_every_stage_marks_what_it_shows(world, tz, twin):
    for p in played(world, tz, twin=twin, tiers=(2,))[:10]:
        assert all(sc.marked for sc in p.contexts)
