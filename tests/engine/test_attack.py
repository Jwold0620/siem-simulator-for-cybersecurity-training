import ipaddress
import re
from collections import Counter
from datetime import date
from random import Random

from siemsim.engine.attack import (ATTACKER_KNOWN_SHARE, NO_REPORTS, attacker_intel, attacker_ip, fake_sha256,
                                   known_addresses, lookalike_domain)
from siemsim.world.addresses import external_ip, geolocate, is_excluded

DOMAIN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")


def edit_distance(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]


def test_attacker_ips_share_pool_with_home_ips():
    rng = Random(5)
    draws = [attacker_ip(rng) for _ in range(1000)]
    for ip, country in draws:
        assert ipaddress.ip_address(ip).is_global and not is_excluded(ip)
        assert geolocate(ip)[0] == country  # the located pool that home and travel addresses come from
    assert len({c for _, c in draws}) >= 8  # from all over, as unknown addresses are


def test_attacker_ip_avoids_the_addresses_it_is_told_to(world):
    known = known_addresses(world)
    assert {p.home_ip for p in world.all_people()} <= known
    assert {c.egress_ip for c in (world.msp, *world.clients)} <= known
    seed = next(s for s in range(100_000) if attacker_ip(Random(s))[0] in known)  # a first draw that lands on one
    ip, country = attacker_ip(Random(seed), avoid=known)
    assert ip not in known and geolocate(ip)[0] == country


def test_attacker_intel_known_share():
    rng = Random(9)
    ip = external_ip(Random(3), country="NL")
    entries = [attacker_intel(ip, "ip", rng, "Reported for password spraying.", ("spray",)) for _ in range(1000)]
    verdicts = Counter(e.verdict for e in entries)
    assert set(verdicts) == {"malicious", "suspicious", "unknown"}
    assert 0.55 <= (verdicts["malicious"] + verdicts["suspicious"]) / 1000 <= 0.65
    assert ATTACKER_KNOWN_SHARE == 0.6
    for e in entries:
        assert (e.indicator, e.kind, e.country) == (ip, "ip", "NL")
        if e.verdict == "unknown":  # looks like an indicator nobody has reported
            assert (e.summary, e.tags, e.first_seen) == (NO_REPORTS, (), None)
        else:
            assert (e.summary, e.tags) == ("Reported for password spraying.", ("spray",))


def test_attacker_intel_first_seen_precedes_the_incident():
    rng = Random(2)
    day = date(2026, 12, 9)
    entries = [attacker_intel("login-portal.example", "domain", rng, "Phishing kit.", (), seen_before=day)
               for _ in range(200)]
    known = [e for e in entries if e.verdict != "unknown"]
    assert known and all(e.first_seen < day for e in known) and len({e.first_seen for e in known}) > 20
    assert all(e.country is None for e in entries)  # only addresses have a country
    assert attacker_intel("abc", "hash", Random(0), "x", ()).first_seen is None


def test_lookalike_domain_resembles():
    for domain in ("ironvale.com", "cedarhollowdental.com", "harvestbridge.org", "ashfordkerr.com",
                   "example.co.uk", "x-ray.com"):  # and the tricks that would break a longer suffix or a label
        made = [lookalike_domain(Random(seed), domain) for seed in range(300)]
        for lookalike in made:
            assert lookalike != domain and edit_distance(lookalike, domain) <= 3, lookalike
            assert DOMAIN.fullmatch(lookalike), lookalike
        if domain.count(".") == 1 and len(domain) > 10:  # the clients' domains, not the short edge cases
            assert len(set(made)) >= 20  # many different tricks and positions


def test_fake_sha256_is_a_hash():
    hashes = {fake_sha256(Random(seed)) for seed in range(50)}
    assert len(hashes) == 50 and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes)
