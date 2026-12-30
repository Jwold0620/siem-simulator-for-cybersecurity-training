"""Indicators for incidents: attacker addresses, lookalike domains, file hashes and what Intel knows of them.

Attacker addresses come from the same pool as every other unknown internet address, so an address never gives
an incident away by its range.
"""
from __future__ import annotations

import re
from datetime import date, timedelta
from random import Random
from typing import Collection, Iterable

from siemsim.engine.family import INTEL_KINDS, UNKNOWN_SUMMARY, IntelEntry
from siemsim.world.addresses import external_ip, geolocate
from siemsim.world.model import World

ATTACKER_KNOWN_SHARE = 0.6  # how often Intel has reports of an attacker's indicator
MALICIOUS_SHARE = 0.7  # of those reports, how many call it malicious rather than suspicious
FIRST_SEEN_DAYS = (1, 400)  # how long before the incident a known indicator was first reported
NO_REPORTS = UNKNOWN_SUMMARY  # what Intel shows for an indicator nobody has reported

HOMOGLYPHS = {"m": "rn", "w": "vv", "o": "0", "l": "1", "i": "l"}
SUFFIXES = ("-it", "-hr", "-us")
TLDS = ("com", "net", "org", "co", "us", "io")
MAX_EDITS = 3
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")


def known_addresses(world: World) -> frozenset[str]:
    """The world's own places on the internet: everyone's home and every office."""
    return frozenset({p.home_ip for p in world.all_people()} | {c.egress_ip for c in (world.msp, *world.clients)})


def attacker_ip(rng: Random, *, avoid: Collection[str] = ()) -> tuple[str, str]:
    """An attacker's address and its country, drawn like any unknown internet address, and none of `avoid`: an
    attacker signing in from a person's home, say, would mislead."""
    ip = external_ip(rng)
    while ip in avoid:
        ip = external_ip(rng)
    located = geolocate(ip)
    assert located is not None, f"{ip} came from the pool but has no location"
    return ip, located[0]


def _edits(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]


def _variants(name: str, rest: str) -> list[str]:
    """One lookalike trick each: a letter that looks like another, a letter dropped, doubled or swapped with its
    neighbour, a short suffix, or another top-level domain."""
    out = [f"{name[:i]}{HOMOGLYPHS[c]}{name[i + 1:]}.{rest}" for i, c in enumerate(name) if c in HOMOGLYPHS]
    if len(name) > 4:
        out += [f"{name[:i]}{name[i + 1:]}.{rest}" for i in range(1, len(name))]
    out += [f"{name[:i + 1]}{name[i:]}.{rest}" for i in range(len(name)) if name[i].isalpha()]
    out += [f"{name[:i]}{name[i + 1]}{name[i]}{name[i + 2:]}.{rest}" for i in range(len(name) - 1)
            if name[i] != name[i + 1]]
    out += [f"{name}{suffix}.{rest}" for suffix in SUFFIXES]
    out += [f"{name}.{tld}" for tld in TLDS if tld != rest]
    return out


def lookalike_domain(rng: Random, domain: str) -> str:
    """A domain a hurried reader takes for `domain`: at most three edits away, and never `domain` itself."""
    domain = domain.lower()
    name, _, rest = domain.partition(".")
    candidates = sorted({v for v in _variants(name, rest) if v != domain and _edits(v, domain) <= MAX_EDITS
                         and all(_LABEL.fullmatch(label) for label in v.split("."))})
    if not candidates:
        raise ValueError(f"can't make a lookalike of {domain!r}")
    return rng.choice(candidates)


def fake_sha256(rng: Random) -> str:
    return f"{rng.getrandbits(256):064x}"


def attacker_intel(indicator: str, kind: str, rng: Random, summary: str, tags: Iterable[str] = (), *,
                   seen_before: date | None = None) -> IntelEntry:
    """What Intel knows of an attacker's indicator: reports in ATTACKER_KNOWN_SHARE of cases, otherwise nothing,
    which looks the same as an indicator nobody has seen. With seen_before (the incident's date), reports carry
    the date they began. Addresses carry their country either way."""
    if kind not in INTEL_KINDS:
        raise ValueError(f"unknown indicator kind {kind!r}")
    located = geolocate(indicator) if kind == "ip" else None
    country = located[0] if located else None
    if rng.random() >= ATTACKER_KNOWN_SHARE:
        return IntelEntry(indicator, kind, "unknown", NO_REPORTS, (), None, country)
    verdict = "malicious" if rng.random() < MALICIOUS_SHARE else "suspicious"
    first_seen = seen_before - timedelta(days=rng.randint(*FIRST_SEEN_DAYS)) if seen_before else None
    return IntelEntry(indicator, kind, verdict, summary, tuple(tags), first_seen, country)
