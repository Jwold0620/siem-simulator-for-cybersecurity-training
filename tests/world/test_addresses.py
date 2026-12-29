import ipaddress
from random import Random

from siemsim.world.addresses import WELL_KNOWN, external_ip, geolocate, is_excluded

COUNTRIES = ("US", "CA", "MX", "GB", "DE", "FR", "NL", "RU", "CN", "IN", "BR", "NG", "VN")


def test_external_ip_never_excluded():
    rng = Random(1)
    for _ in range(10_000):
        ip = external_ip(rng)
        assert ipaddress.ip_address(ip).is_global and not is_excluded(ip), ip


def test_special_purpose_and_well_known_addresses_are_excluded():
    for ip in ("10.1.2.3", "192.168.1.1", "172.20.0.5", "100.64.0.1", "192.0.2.10", "198.51.100.7",
               "203.0.113.200", "198.18.0.5", "224.0.0.1", "240.0.0.1", "127.0.0.1", "169.254.1.1",
               "0.1.2.3", "8.8.8.8", "1.1.1.1"):
        assert is_excluded(ip), ip
    assert not is_excluded("73.45.12.9")


def test_every_country_pool_draws_varied_usable_addresses():
    for cc in COUNTRIES:
        rng = Random(cc)
        ips = {external_ip(rng, country=cc) for _ in range(50)}
        assert len(ips) >= 45, cc
        assert not any(is_excluded(ip) for ip in ips), cc
        assert not any(ip.endswith((".0", ".255")) for ip in ips), cc


def test_kind_filter():
    rng = Random(5)
    hosting = {external_ip(rng, country="US", kind="hosting") for _ in range(30)}
    residential = {external_ip(rng, country="US", kind="residential") for _ in range(30)}
    assert hosting.isdisjoint(residential)


def test_drawn_addresses_geolocate_to_their_pool_country():
    for cc in COUNTRIES:
        rng = Random(f"locate:{cc}")
        for _ in range(20):
            ip = external_ip(rng, country=cc)
            country, city = geolocate(ip)
            assert country == cc and city, ip
    assert geolocate("10.20.30.40") is None


def test_well_known_destinations_are_excluded_but_geolocated():
    assert WELL_KNOWN["google_dns"] == ("8.8.8.8", "8.8.4.4")
    for service, ips in WELL_KNOWN.items():
        for ip in ips:
            assert ipaddress.ip_address(ip).is_global and is_excluded(ip), (service, ip)
            assert geolocate(ip) is not None, (service, ip)
    assert geolocate("8.8.8.8")[0] == "US"
