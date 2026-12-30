from collections import Counter

import pytest

from siemsim.grading.normalize import normalize_host, normalize_indicator, normalize_user


def test_normalize_user_accepts_common_forms(world):
    p = world.client("mfg").people[0]  # on-premises AD: IRONVALE\<sam>
    forms = [f"IRONVALE\\{p.sam}", p.upn, p.sam.upper(), f" {p.sam} ", p.display_name, p.display_name.upper(),
             f"{p.sam}@corp.ironvale.com", f'"{p.sam}"', p.id]
    assert {f: normalize_user(f, world, "mfg") for f in forms} == {f: p.id for f in forms}


def test_normalize_user_accepts_cloud_forms(world):
    p = world.client("dental").people[0]  # Entra-joined: AzureAD\<display name without spaces>
    forms = [f"AzureAD\\{p.display_name.replace(' ', '')}", p.upn, p.upn.upper(), p.display_name]
    assert {f: normalize_user(f, world, "dental") for f in forms} == {f: p.id for f in forms}


def test_technicians_resolve_at_every_client(world):
    tech = world.msp.people[0]
    for client in ("mfg", "dental", "msp"):
        for form in (tech.sam, f"IRONVALE\\{tech.sam}", tech.upn, tech.display_name):
            assert normalize_user(form, world, client) == tech.id, (client, form)


@pytest.mark.parametrize("value", ["", "  ", "SYSTEM", "ANONYMOUS LOGON", "-", "MFG-WS0012$", "nobody-here",
                                   "{sam}@gmail.com", "{outsider}"])
def test_normalize_user_refuses_what_names_no_one(world, value):
    sam, outsider = world.client("mfg").people[0].sam, world.client("law").people[0].upn
    assert normalize_user(value.format(sam=sam, outsider=outsider), world, "mfg") is None


def test_a_shared_display_name_is_ambiguous(world):
    people = world.client("mfg").people
    name = next(n for n, c in Counter(p.display_name for p in people).items() if c > 1)
    twins = [p for p in people if p.display_name == name]
    assert normalize_user(name, world, "mfg") is None
    assert [normalize_user(p.sam, world, "mfg") for p in twins] == [p.id for p in twins]


def test_normalize_host_accepts_fqdn_ip_and_case(world):
    fs = world.host("MFG-FS01")
    forms = [fs.fqdn.lower(), "MFG-FS01", "mfg-fs01", fs.ip, " MFG-FS01 ", "MFG-FS01$", "\\\\MFG-FS01", fs.fqdn + "."]
    assert {f: normalize_host(f, world) for f in forms} == {f: "MFG-FS01" for f in forms}
    ws = world.client("dental").hosts[0]  # Entra-joined: no domain suffix
    assert normalize_host(ws.name.lower(), world) == ws.name and normalize_host(ws.ip, world) == ws.name


@pytest.mark.parametrize("value", ["", "mfg-fs01.evil.example", "203.0.113.9", "GHOST-WS01", "10.40.0.999"])
def test_normalize_host_refuses_unknown_names(world, value):
    assert normalize_host(value, world) is None


def test_normalize_indicator_folds_case_and_refangs():
    assert normalize_indicator(" 203.0.113.9 ") == "203.0.113.9"
    assert normalize_indicator("Login-Example[.]COM.") == "login-example.com"
    assert normalize_indicator("2001:DB8:0::1") == "2001:db8::1"
    assert normalize_indicator("  ") is None
