"""Splunk's own `iplocation` must agree with the country and city our logs give each address."""
from random import Random

import pytest

from siemsim.world.addresses import COUNTRY_WEIGHTS, WELL_KNOWN, external_ip, geolocate

pytestmark = pytest.mark.splunk

NAMES = {"US": "United States", "CA": "Canada", "MX": "Mexico", "GB": "United Kingdom", "DE": "Germany",
         "FR": "France", "NL": "Netherlands", "RU": "Russia", "CN": "China", "IN": "India", "BR": "Brazil",
         "NG": "Nigeria", "VN": "Vietnam", "AU": "Australia", "CH": "Switzerland"}


def splunk_locations(search, ips):
    spl = (f'| makeresults | eval ip=split("{",".join(ips)}", ",") | mvexpand ip | iplocation ip '
           f'| table ip Country City')
    return {r["ip"]: (r.get("Country", ""), r.get("City", "")) for r in search.export(spl, "-1m", "now", max_rows=1000)}


@pytest.mark.parametrize("cc", sorted(COUNTRY_WEIGHTS))
def test_country_pool_matches_splunk_iplocation(search, cc):
    rng = Random(f"geo:{cc}")
    ips = [external_ip(rng, country=cc) for _ in range(60)]
    got = splunk_locations(search, ips)
    expected = {ip: (NAMES[cc], geolocate(ip)[1]) for ip in ips}
    assert {ip: got.get(ip) for ip in ips} == expected


def test_well_known_services_match_splunk_iplocation(search):
    ips = [ip for addresses in WELL_KNOWN.values() for ip in addresses]
    got = splunk_locations(search, ips)
    assert {ip: got.get(ip) for ip in ips} == {ip: (NAMES[geolocate(ip)[0]], geolocate(ip)[1]) for ip in ips}
