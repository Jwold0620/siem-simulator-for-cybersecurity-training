"""Internet addresses for the simulated world.

Every unknown external address (staff homes, travel, attackers, internet noise) comes from
one pool, so an address range never gives the answer away. The pool holds residential and
hosting networks per country, listed in data/address_pools.tsv with the city that Splunk's
own geolocation database gives each of them (built by tools/build_address_pools.py).
WELL_KNOWN holds real service destinations; they are geolocated but never drawn.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_right
from functools import lru_cache
from importlib.resources import files
from random import Random
from typing import NamedTuple

SPECIAL_PURPOSE = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))

WELL_KNOWN: dict[str, tuple[str, ...]] = {
    "google_dns": ("8.8.8.8", "8.8.4.4"),
    "cloudflare_dns": ("1.1.1.1", "1.0.0.1"),
    "quad9_dns": ("9.9.9.9",),
    "google_web": ("142.250.190.78", "142.251.32.110"),
    "microsoft_entra_id": ("20.190.156.42", "40.126.7.33"),
    "microsoft_exchange_online": ("52.96.128.45", "40.97.24.162"),
    "microsoft_sharepoint": ("13.107.137.11", "13.107.139.11"),
    "microsoft_teams": ("52.113.160.12", "52.115.160.40"),
    "microsoft_windows_update": ("13.107.6.200",),
    "zoom": ("170.114.52.2",),
    "github": ("140.82.112.3", "140.82.114.4"),
    "dropbox": ("162.125.1.18",),
    "apple": ("17.253.144.10",),
}

# The published ranges of the WELL_KNOWN services. Nothing inside them is ever drawn.
WELL_KNOWN_BLOCKS = tuple(ipaddress.ip_network(n) for n in (
    "8.8.8.0/24", "8.8.4.0/24", "1.1.1.0/24", "1.0.0.0/24", "9.9.9.0/24",
    "142.250.0.0/15", "20.190.128.0/18", "40.126.0.0/18", "40.96.0.0/13", "52.96.0.0/14",
    "13.104.0.0/14", "52.112.0.0/14", "170.114.0.0/16", "140.82.112.0/20", "162.125.0.0/16",
    "17.0.0.0/8",
))

# Where an unknown internet address comes from when the caller doesn't say.
COUNTRY_WEIGHTS = {"US": 30, "CN": 12, "RU": 8, "DE": 7, "NL": 7, "GB": 6, "FR": 6, "IN": 6,
                   "BR": 6, "VN": 4, "CA": 4, "MX": 2, "NG": 2}
HOSTING_SHARE = 0.4

_EXCLUDED = SPECIAL_PURPOSE + WELL_KNOWN_BLOCKS


class _Net(NamedTuple):
    start: int
    size: int
    country: str
    city: str


@lru_cache(maxsize=1)
def _table() -> tuple[dict[tuple[str, str], list[_Net]], list[int], list[_Net]]:
    pools: dict[tuple[str, str], list[_Net]] = {}
    located: list[_Net] = []
    text = files("siemsim.world").joinpath("data/address_pools.tsv").read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        country, kind, cidr, city = line.split("\t")
        net = ipaddress.ip_network(cidr)
        entry = _Net(int(net.network_address), net.num_addresses, country, city)
        located.append(entry)
        if kind != "service":
            pools.setdefault((country, kind), []).append(entry)
    located.sort()
    return pools, [n.start for n in located], located


def is_excluded(ip: str) -> bool:
    """True for addresses that must never be drawn: special-purpose ranges and WELL_KNOWN services."""
    address = ipaddress.ip_address(ip)
    return not address.is_global or any(address in net for net in _EXCLUDED)


def external_ip(rng: Random, *, country: str | None = None, kind: str | None = None) -> str:
    """A public address from the pool: `kind` is "residential" or "hosting" (any when None)."""
    pools = _table()[0]
    cc = country or rng.choices(list(COUNTRY_WEIGHTS), weights=list(COUNTRY_WEIGHTS.values()))[0]
    if (cc, "residential") not in pools:
        raise ValueError(f"no address pool for country {cc!r}")
    if kind is None:
        kind = "hosting" if (cc, "hosting") in pools and rng.random() < HOSTING_SHARE else "residential"
    nets = pools.get((cc, kind)) or pools[(cc, "residential")]
    while True:
        net = nets[rng.randrange(len(nets))]
        value = net.start + rng.randrange(net.size)
        if value & 0xFF in (0, 255):
            continue
        ip = str(ipaddress.IPv4Address(value))
        if not is_excluded(ip):
            return ip


def geolocate(ip: str) -> tuple[str, str] | None:
    """(country alpha-2, city) for a pool or WELL_KNOWN address; None for anything else."""
    _, starts, located = _table()
    value = int(ipaddress.ip_address(ip))
    i = bisect_right(starts, value) - 1
    if i >= 0 and value < located[i].start + located[i].size:
        return located[i].country, located[i].city
    return None
