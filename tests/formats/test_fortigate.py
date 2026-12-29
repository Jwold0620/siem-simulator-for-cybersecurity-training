from dataclasses import replace
from random import Random

import pytest

from siemsim.formats.fortigate import render_fortigate
from siemsim.formats.validate import parse_fields, validate
from siemsim.world.addresses import external_ip

HEADER = ("date", "time", "devname", "devid", "eventtime", "tz", "logid", "type", "subtype", "level", "vd")


def dns_lookup(**changes):
    fields = {"subtype": "forward", "srcip": "10.40.10.23", "srcport": 51544, "srcintf": "internal",
              "srcintfrole": "lan", "dstip": "8.8.8.8", "dstport": 53, "dstintf": "wan1", "dstintfrole": "wan",
              "sessionid": 48213377, "proto": 17, "action": "accept", "policyid": 4, "service": "DNS",
              "duration": 180, "sentbyte": 64, "rcvdbyte": 128, "sentpkt": 1, "rcvdpkt": 1}
    fields.update(changes)
    return fields


def test_traffic_line_valid(world, tz, T):
    mfg = world.client("mfg")
    event = render_fortigate(T, mfg, tz, "traffic", dns_lookup())
    assert validate(event) == []
    fields = parse_fields(event)
    assert tuple(event.raw.split(" ")[i].split("=")[0] for i in range(len(HEADER))) == HEADER
    assert (fields["date"], fields["time"], fields["devname"], fields["type"]) == ("2026-12-09", "10:30:00", "MFG-FW01", "traffic")
    assert {"srcip", "dstip", "srcport", "dstport", "action", "policyid", "service", "sentbyte", "rcvdbyte"} <= set(fields)
    assert ' devname="MFG-FW01" ' in event.raw and ' service="DNS" ' in event.raw
    assert " srcport=51544 " in event.raw and " srcip=10.40.10.23 " in event.raw and event.raw.startswith("date=2026-12-09 time=10:30:00 ")
    assert (event.sourcetype, event.index, event.source, event.host, event.client) == (
        "fortigate_traffic", "firewall", "udp:514", "MFG-FW01", "mfg")


def test_traffic_tz_offset(world, tz, T):
    assert parse_fields(render_fortigate(T, world.client("law"), tz, "traffic", dns_lookup()))["tz"] == "-0600"


def inbound_rdp(world, **changes):
    fields = dns_lookup(subtype="local", srcip=external_ip(Random(7), country="RU"), srcintf="wan1", srcintfrole="wan",
                        dstip=world.client("mfg").egress_ip, dstport=3389, dstintf="root", dstintfrole="undefined",
                        srccountry="RU", proto=6, action="deny", policyid=0, service="RDP", duration=0, sentbyte=0,
                        rcvdbyte=0, sentpkt=0, rcvdpkt=0)
    fields.update(changes)
    return fields


def test_traffic_countries_come_from_addresses(world, tz, T):
    fields = parse_fields(render_fortigate(T, world.client("mfg"), tz, "traffic", dns_lookup()))
    assert (fields["srccountry"], fields["dstcountry"]) == ("Reserved", "United States")
    event = render_fortigate(T, world.client("mfg"), tz, "traffic", inbound_rdp(world))
    assert validate(event) == []
    assert (parse_fields(event)["srccountry"], parse_fields(event)["dstcountry"]) == ("Russian Federation", "United States")
    assert parse_fields(event)["logid"] == "0001000014"


def test_validate_flags_country_that_disagrees_with_address(world, tz, T):
    event = render_fortigate(T, world.client("mfg"), tz, "traffic", inbound_rdp(world, srccountry="CN"))
    assert any("srccountry" in e for e in validate(event))


def test_quoted_values_round_trip(world, tz, T):
    message = 'User "jdoe" said \\ hello'
    fields = {"subtype": "vpn", "logdesc": "SSL VPN login fail", "action": "ssl-login-fail", "tunneltype": "ssl-web",
              "remip": "95.24.17.9", "user": "jdoe", "group": "N/A", "reason": "sslvpn_login_permission_denied",
              "msg": message}
    event = render_fortigate(T, world.client("law"), tz, "event", fields)
    assert validate(event) == []
    assert parse_fields(event)["msg"] == message


def test_vpn_failure_requires_user_and_remip(world, tz, T):
    fields = {"subtype": "vpn", "logdesc": "SSL VPN login fail", "action": "ssl-login-fail", "tunneltype": "ssl-web",
              "remip": "95.24.17.9", "group": "N/A", "reason": "sslvpn_login_unknown_user", "msg": "SSL user failed to logged in"}
    errors = validate(render_fortigate(T, world.client("law"), tz, "event", fields))
    assert any("user" in e for e in errors)
    del fields["remip"]
    fields["user"] = "jdoe"
    assert any("remip" in e for e in validate(render_fortigate(T, world.client("law"), tz, "event", fields)))


def test_validate_flags_wrong_sourcetype_and_unquoted_strings(world, tz, T):
    event = render_fortigate(T, world.client("mfg"), tz, "traffic", dns_lookup())
    assert validate(replace(event, sourcetype="fortigate_utm"))
    assert validate(replace(event, raw=event.raw.replace('service="DNS"', "service=DNS")))
    assert validate(replace(event, raw=event.raw.replace("srcport=51544", 'srcport="51544"')))


def test_validate_flags_header_identity_and_address_mistakes(world, tz, T):
    event = render_fortigate(T, world.client("mfg"), tz, "traffic", dns_lookup())
    def errors(**changes):
        return " | ".join(validate(replace(event, **changes)))
    assert "start with" in errors(raw=event.raw.replace(' vd="root"', "") + ' vd="root"')
    assert "devname" in errors(host="LAW-FW01")
    assert "logid" in errors(raw=event.raw.replace('logid="0000000013"', 'logid="0001000014"'))
    assert "srcip" in errors(raw=event.raw.replace("srcip=10.40.10.23", "srcip=10.40.10"))


def test_render_rejects_unknown_log_kinds_and_countries(world, tz, T):
    mfg = world.client("mfg")
    with pytest.raises(ValueError):
        render_fortigate(T, mfg, tz, "traffic", dns_lookup(subtype="sideways"))
    with pytest.raises(ValueError):
        render_fortigate(T, mfg, tz, "traffic", dns_lookup(dstcountry="ZZ"))


def test_eventtimes_differ_within_one_microsecond(world, tz, T):
    mfg = world.client("mfg")
    first = parse_fields(render_fortigate(T, mfg, tz, "traffic", dns_lookup(sessionid=1)))["eventtime"]
    second = parse_fields(render_fortigate(T, mfg, tz, "traffic", dns_lookup(sessionid=2)))["eventtime"]
    assert first != second and first[:16] == second[:16] == "1796833800000000"
