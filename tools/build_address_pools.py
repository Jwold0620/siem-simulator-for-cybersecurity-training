"""Build src/siemsim/world/data/address_pools.tsv, the simulator's internet address pools.

Each country has residential and hosting candidate blocks below (public ISP and hosting
allocations). Splunk's bundled geolocation database (DB-IP IP to City Lite) decides which
parts of each block are used: only networks it places wholly in the expected country, merged
per city, so that our logs and Splunk's `iplocation` command agree on country and city.
Up to three of the largest single-city networks of at least /24 are kept per block (in three
different cities for residential blocks).

Run it again after a Splunk upgrade (new database) and rerun the `splunk`-marked geo test:

    docker cp siemsim-splunk-1:/opt/splunk/share/dbip-city-lite.mmdb /tmp/dbip.mmdb
    pip install maxminddb
    python tools/build_address_pools.py /tmp/dbip.mmdb
"""
import ipaddress
import sys
from collections import defaultdict
from pathlib import Path

import maxminddb

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from siemsim.world.addresses import SPECIAL_PURPOSE, WELL_KNOWN, WELL_KNOWN_BLOCKS  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "src/siemsim/world/data/address_pools.tsv"
PER_BLOCK = 3
MAX_PREFIX = 24

CANDIDATES = {
 "US": {"residential": ["73.0.0.0/8", "98.192.0.0/10", "71.192.0.0/12", "71.224.0.0/12", "76.96.0.0/11", "96.224.0.0/11",
                        "70.160.0.0/11", "98.160.0.0/11", "76.192.0.0/10", "107.192.0.0/10", "75.128.0.0/12", "97.64.0.0/10"],
        "hosting": ["54.80.0.0/13", "54.144.0.0/14", "52.0.0.0/15", "52.20.0.0/14", "34.192.0.0/12", "3.208.0.0/12",
                    "18.204.0.0/14", "35.168.0.0/13", "104.131.0.0/16", "162.243.0.0/16", "45.33.0.0/17", "35.184.0.0/13", "40.76.0.0/14"]},
 "CA": {"residential": ["99.224.0.0/11", "174.112.0.0/12", "70.48.0.0/13", "184.144.0.0/12", "24.64.0.0/13", "68.144.0.0/12",
                        "75.152.0.0/13", "96.48.0.0/12", "24.200.0.0/13"],
        "hosting": ["144.217.0.0/16", "158.69.0.0/16", "192.99.0.0/16", "167.114.0.0/16", "15.222.0.0/15", "35.182.0.0/15", "99.79.0.0/16"]},
 "MX": {"residential": ["187.128.0.0/11", "187.160.0.0/11", "189.128.0.0/11", "189.160.0.0/11", "201.96.0.0/11", "201.128.0.0/11",
                        "177.224.0.0/12", "187.188.0.0/14", "189.203.0.0/16", "187.192.0.0/12"], "hosting": []},
 "GB": {"residential": ["86.128.0.0/10", "81.128.0.0/11", "31.48.0.0/13", "109.144.0.0/12", "217.32.0.0/12", "2.96.0.0/12",
                        "5.64.0.0/13", "90.192.0.0/11", "86.0.0.0/11", "81.96.0.0/12", "89.240.0.0/12", "82.0.0.0/14"],
        "hosting": ["3.8.0.0/14", "18.130.0.0/16", "18.132.0.0/14", "35.176.0.0/15", "35.178.0.0/15", "52.56.0.0/16", "178.79.128.0/18"]},
 "DE": {"residential": ["79.192.0.0/10", "87.128.0.0/10", "91.0.0.0/10", "93.192.0.0/10", "217.224.0.0/11", "84.128.0.0/10",
                        "80.128.0.0/11", "217.80.0.0/12", "88.64.0.0/12", "92.192.0.0/11", "77.0.0.0/14"],
        "hosting": ["88.198.0.0/16", "78.46.0.0/15", "136.243.0.0/16", "148.251.0.0/16", "144.76.0.0/16", "46.4.0.0/16", "5.9.0.0/16",
                    "176.9.0.0/16", "159.69.0.0/16", "116.203.0.0/16", "88.99.0.0/16", "138.201.0.0/16", "18.184.0.0/15", "3.120.0.0/14", "35.156.0.0/14"]},
 "FR": {"residential": ["90.0.0.0/9", "86.192.0.0/10", "92.128.0.0/10", "2.0.0.0/12", "81.48.0.0/12", "83.192.0.0/11", "109.208.0.0/12",
                        "88.160.0.0/11", "78.192.0.0/10", "82.224.0.0/11", "77.192.0.0/10", "93.0.0.0/11", "176.128.0.0/10", "5.48.0.0/12"],
        "hosting": ["137.74.0.0/16", "151.80.0.0/16", "87.98.128.0/17", "193.70.0.0/17", "51.254.0.0/15", "91.121.0.0/16", "94.23.0.0/16",
                    "188.165.0.0/16", "178.32.0.0/15", "5.135.0.0/16", "37.59.0.0/16", "37.187.0.0/16", "46.105.0.0/16", "176.31.0.0/16",
                    "62.210.0.0/16", "163.172.0.0/16", "195.154.0.0/16", "212.83.128.0/19"]},
 "NL": {"residential": ["77.160.0.0/12", "86.80.0.0/12", "145.128.0.0/11", "84.24.0.0/13", "62.194.0.0/15", "94.208.0.0/12",
                        "217.120.0.0/13", "82.72.0.0/14", "31.20.0.0/14", "77.248.0.0/14"],
        "hosting": ["85.17.0.0/16", "95.211.0.0/16", "37.48.64.0/18", "5.79.64.0/18", "212.32.224.0/19", "146.185.128.0/19",
                    "149.210.128.0/17", "136.144.128.0/17", "13.80.0.0/15", "188.166.0.0/17", "178.62.128.0/17"]},
 "RU": {"residential": ["95.24.0.0/13", "109.252.0.0/14", "178.64.0.0/12", "91.76.0.0/14", "92.100.0.0/14", "176.192.0.0/11",
                        "31.173.0.0/16", "188.162.0.0/15", "178.176.0.0/14", "95.32.0.0/12", "79.104.0.0/14", "213.87.0.0/16"],
        "hosting": ["51.250.0.0/17", "84.201.128.0/18", "95.213.128.0/17", "87.236.16.0/20", "92.53.96.0/19", "176.57.208.0/20", "130.193.32.0/19"]},
 "CN": {"residential": ["114.80.0.0/12", "116.224.0.0/12", "113.64.0.0/11", "61.128.0.0/10", "222.64.0.0/11", "101.80.0.0/12",
                        "223.64.0.0/11", "120.192.0.0/10", "112.0.0.0/10", "117.128.0.0/10", "123.112.0.0/12", "114.240.0.0/12", "60.0.0.0/11"],
        "hosting": ["39.96.0.0/13", "101.200.0.0/15", "120.24.0.0/14", "112.124.0.0/14", "121.40.0.0/14", "115.28.0.0/15", "182.92.0.0/16",
                    "118.89.0.0/16", "123.206.0.0/15", "111.230.0.0/16", "129.204.0.0/16", "49.232.0.0/14", "81.68.0.0/14",
                    "119.3.0.0/16", "121.36.0.0/15", "124.70.0.0/16", "139.9.0.0/16", "47.92.0.0/14"]},
 "IN": {"residential": ["49.32.0.0/11", "106.192.0.0/11", "157.32.0.0/12", "122.160.0.0/12", "182.64.0.0/12", "223.176.0.0/12",
                        "117.192.0.0/10", "59.88.0.0/13", "59.144.0.0/12", "49.204.0.0/14", "42.104.0.0/13", "106.66.0.0/15"],
        "hosting": ["13.126.0.0/15", "13.232.0.0/14", "3.6.0.0/15", "3.108.0.0/14", "15.206.0.0/15", "35.154.0.0/16", "52.66.0.0/16"]},
 "BR": {"residential": ["177.32.0.0/11", "187.0.0.0/12", "189.0.0.0/11", "201.0.0.0/12", "186.192.0.0/11", "187.64.0.0/11",
                        "189.32.0.0/11", "191.176.0.0/12", "179.208.0.0/12", "177.0.0.0/12", "179.96.0.0/11", "200.140.0.0/14"],
        "hosting": ["18.228.0.0/16", "18.229.0.0/16", "18.230.0.0/16", "54.207.0.0/16", "54.232.0.0/16", "54.94.0.0/16", "177.71.128.0/17", "15.228.0.0/15"]},
 "NG": {"residential": ["105.112.0.0/12", "102.89.0.0/16", "102.88.0.0/16", "197.210.0.0/16", "41.184.0.0/16", "41.190.0.0/16",
                        "129.205.0.0/16", "154.118.0.0/16", "197.211.0.0/16", "41.58.0.0/16", "102.67.0.0/16"], "hosting": []},
 "VN": {"residential": ["113.160.0.0/11", "14.160.0.0/11", "123.16.0.0/12", "222.252.0.0/14", "27.64.0.0/12", "171.224.0.0/11",
                        "116.96.0.0/12", "115.72.0.0/13", "1.52.0.0/14", "42.112.0.0/13", "58.186.0.0/15", "118.68.0.0/14", "183.80.0.0/13"], "hosting": []},
}


def city_networks(reader, block, cc):
    """Networks inside `block` that the database places in `cc`, merged per city."""
    by_city = defaultdict(list)
    net = ipaddress.ip_network(block)
    ip = int(net.network_address)
    end = int(net.broadcast_address)
    while ip <= end:
        rec, plen = reader.get_with_prefix_len(str(ipaddress.ip_address(ip)))
        found = ipaddress.ip_network((ip, plen), strict=False)
        lo, hi = max(int(found.network_address), ip), min(int(found.broadcast_address), end)
        city = ((rec or {}).get("city") or {}).get("names", {}).get("en")
        if rec and rec.get("country", {}).get("iso_code") == cc and city:
            by_city[city].extend(ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)))
        ip = hi + 1
    return {city: list(ipaddress.collapse_addresses(nets)) for city, nets in by_city.items()}


def clean(network):
    return not any(network.overlaps(other) for other in (*SPECIAL_PURPOSE, *WELL_KNOWN_BLOCKS))


def main(path):
    reader = maxminddb.open_database(path)
    names = {}
    lines = []
    for cc, kinds in CANDIDATES.items():
        for kind, blocks in kinds.items():
            for block in blocks:
                found = city_networks(reader, block, cc)
                best = sorted(((n, city) for city, nets in found.items() for n in nets
                               if n.prefixlen <= MAX_PREFIX and clean(n)),
                              key=lambda item: (item[0].prefixlen, int(item[0].network_address)))
                kept = []
                for network, city in best:
                    # Residential networks spread over cities; hosting keeps the biggest data centers.
                    if kind == "residential" and any(city == c for _, c in kept):
                        continue
                    kept.append((network, city))
                    lines.append(f"{cc}\t{kind}\t{network}\t{city}")
                    if len(kept) == PER_BLOCK:
                        break
                if not kept:
                    print(f"no usable network in {cc} {kind} {block}", file=sys.stderr)
        rec = reader.get(lines[-1].split("\t")[2].split("/")[0])
        names[cc] = rec["country"]["names"]["en"]
    for service, ips in WELL_KNOWN.items():
        for ip in ips:
            rec = reader.get(ip) or {}
            cc = rec.get("country", {}).get("iso_code")
            if not cc:
                print(f"no country for {service} {ip}", file=sys.stderr)
                continue
            city = (rec.get("city") or {}).get("names", {}).get("en", "")
            lines.append(f"{cc}\tservice\t{ip}/32\t{city}")
    header = ("# Generated by tools/build_address_pools.py: country, kind, network, city.\n"
              "# Country and city checks: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0,\n"
              "# from the database bundled with splunk/splunk:10.9.0.\n")
    OUT.write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} networks to {OUT}")
    print("country names:", names)


if __name__ == "__main__":
    main(sys.argv[1])
