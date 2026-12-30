import ipaddress
from collections import Counter
from dataclasses import replace
from datetime import date, timedelta

from siemsim.world.addresses import is_excluded
from siemsim.world.build import build_world

E = date(2026, 12, 1)
SIZES = {"dental": 15, "law": 40, "nonprofit": 25, "mfg": 1500}


def test_world_is_deterministic():
    assert build_world(7, E) == build_world(7, E)
    assert build_world(7, E) != build_world(8, E)


def test_client_sizes_match_spec(world):
    for client in world.clients:
        staff = [p for p in client.people if p.role not in {"service", "shared", "msp_tech"} and p.employed_on(E)]
        assert len(staff) == SIZES[client.key], client.key
    assert sorted(c.key for c in world.clients) == sorted(SIZES)
    assert len([p for p in world.msp.people if p.role == "msp_tech"]) == 6


def test_hires_and_leavers_after_epoch(world):
    mfg = world.client("mfg")
    hires = [p for p in mfg.people if p.hired is not None]
    leavers = [p for p in mfg.people if p.leaves is not None]
    assert 18 <= len(hires) <= 30
    assert 18 <= len(leavers) <= 30
    for day in [p.hired for p in hires] + [p.leaves for p in leavers]:
        assert E < day <= E + timedelta(days=365)
    for key in ("dental", "law", "nonprofit"):
        people = world.client(key).people
        assert 2 <= sum(p.hired is not None for p in people) <= 6, key
        assert 2 <= sum(p.leaves is not None for p in people) <= 6, key


def test_names_unique(world):
    for client in (world.msp, *world.clients):
        sams = [p.sam.lower() for p in client.people]
        upns = [p.upn.lower() for p in client.people]
        assert len(set(sams)) == len(sams), client.key
        assert len(set(upns)) == len(upns), client.key
    names = [h.name for h in world.all_hosts()]
    assert len(set(names)) == len(names)


def test_account_name_shapes(world):
    mfg_user = next(p for p in world.client("mfg").people if p.role == "staff")
    assert mfg_user.upn == f"{mfg_user.sam}@ironvale.com"
    law_user = next(p for p in world.client("law").people if p.role == "staff")
    assert law_user.upn.endswith("@ashfordkerr.com") and "." in law_user.upn.split("@")[0]
    tech = world.msp.people[0]
    assert tech.role == "msp_tech" and tech.sam.startswith("rmit-")


def test_hostname_prefixes(world):
    for client in world.clients:
        assert client.hosts and all(h.name.startswith(client.prefix) for h in client.hosts), client.key
    assert world.msp.prefix == "RMIT-" and world.msp.hosts == ()


def test_mfg_has_ad_and_servers(world):
    mfg = world.client("mfg")
    assert (mfg.ad_domain, mfg.ad_fqdn) == ("IRONVALE", "corp.ironvale.com")
    assert Counter(h.kind for h in mfg.hosts)["dc"] >= 2
    assert {"MFG-DC01", "MFG-DC02", "MFG-FS01", "MFG-FS02", "MFG-APP01", "MFG-SQL01", "MFG-SCAN01"} <= {
        h.name for h in mfg.hosts}
    assert any("file" in h.roles for h in mfg.hosts)
    assert world.host("MFG-DC01").fqdn == "MFG-DC01.corp.ironvale.com"
    assert [h.name for h in mfg.hosts if "backup" in h.roles] == ["MFG-BKP01"]


def test_nonprofit_has_a_shared_volunteer_account(world):
    npo = world.client("nonprofit")
    (shared,) = [p for p in npo.people if p.role == "shared"]
    assert (shared.sam, shared.upn, shared.display_name) == ("volunteers", "volunteers@harvestbridge.org", "HBA Volunteers")
    assert shared.workstation is None and shared.hired is None and shared.leaves is None
    assert not [p for c in world.clients if c.key != "nonprofit" for p in c.people if p.role == "shared"]


def test_cloud_only_clients_have_no_ad(world):
    for key in ("dental", "law", "nonprofit"):
        client = world.client(key)
        assert client.ad_domain is None and client.ad_fqdn is None, key
    assert world.host("LAW-SRV01").kind == "server"
    assert world.host("LAW-SRV01").fqdn == "LAW-SRV01"


def test_mfg_endpoint_logging_share(world):
    workstations = [h for h in world.client("mfg").hosts if h.kind == "workstation"]
    share = sum(h.logs_endpoint for h in workstations) / len(workstations)
    assert 0.22 <= share <= 0.28


def test_servers_and_small_clients_all_log(world):
    for host in world.all_hosts():
        if host.kind in ("server", "dc") or host.client != "mfg":
            assert host.logs_endpoint, host.name


def test_internet_exposed_hosts(world):
    exposed = [h for h in world.all_hosts() if "internet_exposed" in h.roles]
    assert sorted(h.client for h in exposed) == ["law", "mfg"]


def test_internal_ips_inside_client_subnet(world):
    for client in world.clients:
        net = ipaddress.ip_network(client.subnet)
        assert all(ipaddress.ip_address(h.ip) in net for h in client.hosts), client.key
        assert len({h.ip for h in client.hosts}) == len(client.hosts), client.key


def test_world_external_ips_public_and_geolocated(world):
    people = list(world.all_people())
    for ip in [c.egress_ip for c in world.clients] + [p.home_ip for p in people]:
        assert ipaddress.ip_address(ip).is_global and not is_excluded(ip), ip
        assert ip in world.geo, ip
    assert sum(world.geo[p.home_ip][0] == "US" for p in people) / len(people) >= 0.95
    assert all(world.geo[p.home_ip][0] == p.home_country for p in people)


def test_workstation_owners_and_lookups(world):
    owned = [p for p in world.all_people() if p.workstation]
    assert owned
    for person in owned[:50]:
        assert world.host(person.workstation).primary_user == person.id
    fs01 = world.host("MFG-FS01")
    assert world.host_by_ip(fs01.ip) == fs01
    assert world.host_by_ip("203.0.113.9") is None
    someone = world.client("law").people[3]
    assert world.person(someone.id) == someone


def test_employment_runs_from_hire_day_until_leave_day(world):
    person = replace(world.client("law").people[0], hired=date(2027, 1, 10), leaves=date(2027, 3, 1))
    assert not person.employed_on(date(2027, 1, 9))
    assert person.employed_on(date(2027, 1, 10))
    assert person.employed_on(date(2027, 2, 28))
    assert not person.employed_on(date(2027, 3, 1))
    assert replace(person, hired=None, leaves=None).employed_on(date(2026, 1, 1))


def test_people_have_their_own_home_addresses(world):
    people = [p for p in world.all_people() if p.role not in ("service", "shared")]
    homes = [p.home_ip for p in people]
    assert len(set(homes)) == len(homes)
    assert not set(homes) & {c.egress_ip for c in (world.msp, *world.clients)}
    service = [p for p in world.client("mfg").people if p.role == "service"]
    assert service and all(p.home_ip == world.client("mfg").egress_ip for p in service)


def test_shop_floor_staff_share_pcs_and_supervisors_have_desks(world):
    mfg = world.client("mfg")
    floor = [p for p in mfg.people if p.department == "Production"]
    assert all(p.workstation is None for p in floor if p.role == "staff")
    assert all(p.workstation for p in floor if p.role == "manager")
    shared = [h for h in mfg.hosts if "shopfloor" in h.roles]
    assert len(shared) == 40 and all(h.primary_user is None for h in shared)
