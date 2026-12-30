from datetime import timedelta
from random import Random

import pytest

from siemsim.actions.cloud import cloud_signin, m365_operation
from siemsim.actions.network import (SVCHOST, inbound_session, ips_hit, local_deny, outbound_session, resolve,
                                     sysmon_logs_connection, sysmon_logs_query, tunnel_session, vpn_login, vpn_logout,
                                     web_filter_hit)
from siemsim.actions.process import process_start
from siemsim.formats.fortigate import COUNTRY_NAMES
from siemsim.formats.schemas import ENTRA_ERRORS
from siemsim.formats.validate import parse_fields, validate
from siemsim.world.addresses import WELL_KNOWN, external_ip, geolocate

EXCHANGE = WELL_KNOWN["microsoft_exchange_online"][0]
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
LOG4J = "Apache.Log4j.Error.Log.Remote.Code.Execution"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
SITE = "downloads.northwind-tools.com"


def assert_valid(group):
    assert group.events
    for event in group.events:
        assert validate(event) == [], (event.sourcetype, validate(event))


def workstation(world, *, logging=True):
    return next(h for h in world.client("mfg").hosts if h.kind == "workstation" and h.logs_endpoint == logging)


def started(ctx, world, T, image, command_line):
    ws = workstation(world)
    person = next(p for p in world.client("mfg").people if p.workstation == ws.name)
    root = ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date())
    return ws, process_start(ctx, ws, root, image, command_line, T)[1]


def browser(ctx, world, T):
    return started(ctx, world, T, EDGE, f'"{EDGE}" --single-argument https://outlook.office365.com/')


def powershell(ctx, world, T):
    return started(ctx, world, T, POWERSHELL, f"{POWERSHELL} -NoProfile -Command iwr https://{SITE}/setup.zip")


def test_outbound_session_consistent_across_sources(ctx, world, T):
    ws, ps = powershell(ctx, world, T)
    address = resolve(ctx, SITE)
    group = outbound_session(ctx, ws, address, 443, T, proc=ps, dns_name=SITE)
    assert_valid(group)
    dns, conn, fw = group.events
    assert [e.sourcetype for e in group.events] == ["XmlWinEventLog", "XmlWinEventLog", "fortigate_traffic"]
    dns_f, conn_f, fw_f = map(parse_fields, group.events)
    assert (dns_f["EventID"], dns_f["QueryName"], dns_f["Image"], dns_f["ProcessGuid"]) == ("22", SITE, POWERSHELL, ps.guid)
    assert f"::ffff:{address};" in dns_f["QueryResults"]
    assert (conn_f["EventID"], conn_f["DestinationIp"], conn_f["DestinationPort"], conn_f["Protocol"]) == ("3", address, "443", "tcp")
    assert (conn_f["Image"], conn_f["ProcessGuid"], conn_f["User"], conn_f["SourceIp"]) == (POWERSHELL, ps.guid, ps.user, ws.ip)
    egress = world.client("mfg").egress_ip
    assert (fw_f["srcip"], fw_f["dstip"], fw_f["trandisp"], fw_f["transip"]) == (ws.ip, address, "snat", egress)
    assert (fw_f["srcport"], fw_f["service"]) == (conn_f["SourcePort"], "HTTPS")
    assert fw_f["dstcountry"] == COUNTRY_NAMES[geolocate(address)[0]]
    assert dns.time <= conn.time <= fw.time
    assert fw.time - conn.time >= timedelta(seconds=int(fw_f["duration"]))


def test_sysmon_filters_network_events_like_community_configs(ctx, world, T):
    ws, edge = browser(ctx, world, T)
    # A browser's connections and Microsoft's own names are filtered out; the firewall still logs the session.
    (fw,) = outbound_session(ctx, ws, EXCHANGE, 443, T, proc=edge, dns_name="outlook.office365.com").events
    assert fw.sourcetype == "fortigate_traffic"
    dns, fw = outbound_session(ctx, ws, resolve(ctx, SITE), 443, T, proc=edge, dns_name=SITE).events
    assert (parse_fields(dns)["EventID"], parse_fields(dns)["Image"], fw.sourcetype) == ("22", EDGE, "fortigate_traffic")
    # Remote-access ports are logged whatever the program; so is anything run from the user's profile.
    rdp, _ = outbound_session(ctx, ws, resolve(ctx, SITE), 3389, T).events
    assert (parse_fields(rdp)["EventID"], parse_fields(rdp)["DestinationPort"]) == ("3", "3389")
    assert sysmon_logs_connection(r"C:\Users\jdoe\AppData\Local\Temp\upd.exe", 443)
    assert sysmon_logs_connection(r"C:\Windows\System32\rundll32.exe", 443)
    assert not sysmon_logs_connection(r"C:\Windows\System32\svchost.exe", 443)
    assert not sysmon_logs_connection(r"C:\Users\jdoe\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 443)
    assert sysmon_logs_query("www.example-news.com") and sysmon_logs_query("login.microsoftonline.com.evil.example")
    assert not any(map(sysmon_logs_query, ("microsoft.com", "LOGIN.MicrosoftOnline.com.", "ironvale.sharepoint.com",
                                            "10.0.40.10.in-addr.arpa")))


def test_outbound_country_service_and_sizes_follow_the_destination(ctx, world, T):
    ws, ps = powershell(ctx, world, T)
    group = outbound_session(ctx, ws, "1.1.1.1", 53, T, proc=ps)
    assert_valid(group)
    conn, fw = group.events
    assert (parse_fields(conn)["EventID"], parse_fields(conn)["Protocol"], parse_fields(conn)["Image"]) == (
        "3", "udp", POWERSHELL)
    assert (parse_fields(fw)["service"], parse_fields(fw)["proto"], parse_fields(fw)["dstcountry"]) == ("DNS", "17", "Australia")
    assert parse_fields(fw)["duration"] == "180"
    exact = parse_fields(outbound_session(ctx, ws, EXCHANGE, 443, T, sent=4410, rcvd=38211, duration=62, action="close").events[-1])
    assert (exact["sentbyte"], exact["rcvdbyte"], exact["duration"], exact["action"]) == ("4410", "38211", "62", "close")
    assert parse_fields(outbound_session(ctx, ws, EXCHANGE, 8443, T).events[-1])["service"] == "tcp/8443"
    assert (parse_fields(fw)["action"], parse_fields(outbound_session(ctx, ws, EXCHANGE, 443, T).events[-1])["action"]) == (
        "accept", "close")
    denied = parse_fields(outbound_session(ctx, ws, EXCHANGE, 443, T, action="deny").events[-1])
    assert (denied["action"], denied["trandisp"], denied["policyid"], denied["sentbyte"]) == ("deny", "noop", "0", "0")
    assert "transip" not in denied
    with pytest.raises(ValueError):
        outbound_session(ctx, ws, "1.1.1.1", 53, T, dst_country="US")
    with pytest.raises(ValueError):
        outbound_session(ctx, ws, world.host("MFG-FS01").ip, 445, T)
    with pytest.raises(ValueError, match="not a public address the world knows"):
        outbound_session(ctx, ws, "203.0.114.10", 443, T)


def test_outbound_from_nonlogging_host_is_firewall_only(ctx, world, T):
    ws = workstation(world, logging=False)
    assert sysmon_logs_query(SITE)  # a lookup a logging host's Sysmon would record
    for address, name in ((EXCHANGE, "outlook.office365.com"), (resolve(ctx, SITE), SITE)):
        group = outbound_session(ctx, ws, address, 443, T, dns_name=name)
        assert_valid(group)
        (fw,) = group.events
        assert fw.sourcetype == "fortigate_traffic" and parse_fields(fw)["srcip"] == ws.ip


def test_outbound_without_a_process_is_a_services_lookup(ctx, world, T):
    ws = workstation(world)
    group = outbound_session(ctx, ws, resolve(ctx, SITE), 443, T, dns_name=SITE)
    assert_valid(group)
    dns = parse_fields(group.events[0])
    assert (dns["EventID"], dns["QueryName"], dns["Image"]) == ("22", SITE, SVCHOST)


def test_session_ids_increase_per_firewall(ctx, world, T):
    ws = workstation(world)
    ids = [int(parse_fields(outbound_session(ctx, ws, EXCHANGE, 443, T).events[-1])["sessionid"]) for _ in range(4)]
    assert ids == sorted(ids) and len(set(ids)) == 4


def test_inbound_denied_session(ctx, world, T):
    mfg = world.client("mfg")
    scanner = external_ip(Random(3), country="CN")
    group = inbound_session(ctx, mfg, scanner, "CN", None, 3389, T, "deny")
    assert_valid(group)
    fields = parse_fields(group.events[0])
    assert (fields["action"], fields["srcip"], fields["dstip"], fields["srccountry"]) == ("deny", scanner, mfg.egress_ip, COUNTRY_NAMES["CN"])
    assert (fields["subtype"], fields["service"], fields["sentbyte"], fields["policyid"]) == ("local", "RDP", "0", "0")
    with pytest.raises(ValueError):
        inbound_session(ctx, mfg, scanner, "RU", None, 3389, T, "deny")
    with pytest.raises(ValueError):
        inbound_session(ctx, mfg, scanner, "CN", None, 3389, T, "accept")


def test_inbound_port_forward_names_the_internal_server(ctx, world, T):
    law, server = world.client("law"), world.host("LAW-SRV01")
    attacker = external_ip(Random(4), country="NL")
    group = inbound_session(ctx, law, attacker, "NL", server, 3389, T, "close")
    assert_valid(group)
    fields = parse_fields(group.events[0])
    assert (fields["subtype"], fields["dstip"], fields["trandisp"], fields["tranip"], fields["tranport"]) == (
        "forward", law.egress_ip, "dnat", server.ip, "3389")
    assert int(fields["sentbyte"]) > 0 and int(fields["duration"]) > 0
    assert f" tranip={server.ip} tranport=3389 " in group.events[0].raw


def test_inbound_session_takes_the_sizes_it_is_given(ctx, world, T):
    """A long Remote Desktop connection is logged once, when it closes, with its own totals."""
    law, server = world.client("law"), world.host("LAW-SRV01")
    group = inbound_session(ctx, law, external_ip(Random(6), country="NL"), "NL", server, 3389, T, "accept",
                            sent=4_200, rcvd=91_000, duration=1_800)
    assert_valid(group)
    fields = parse_fields(group.events[0])
    assert (fields["sentbyte"], fields["rcvdbyte"], fields["duration"], fields["action"]) == (
        "4200", "91000", "1800", "close")
    assert timedelta(seconds=1_800) <= group.events[0].time - T < timedelta(seconds=1_801)


def test_vpn_login_success_and_failure(ctx, world, T):
    mfg = world.client("mfg")
    person = mfg.people[0]
    home_country = geolocate(person.home_ip)[0]
    attacker = external_ip(Random(5), country="RU")
    results = [vpn_login(ctx, mfg, person.sam, person.home_ip, home_country, T, True),
               vpn_login(ctx, mfg, person.sam, attacker, "RU", T, False),
               vpn_login(ctx, mfg, "administrator", attacker, "RU", T, False)]
    for group in results:
        assert_valid(group)
    up, wrong_password, unknown_user = (parse_fields(g.events[0]) for g in results)
    assert (up["subtype"], up["action"], up["user"], up["remip"]) == ("vpn", "tunnel-up", person.sam, person.home_ip)
    assert f" tunnelip={up['tunnelip']} " in results[0].events[0].raw and up["tunnelip"].startswith("10.212.134.")
    assert (wrong_password["action"], wrong_password["reason"], wrong_password["remip"]) == (
        "ssl-login-fail", "sslvpn_login_permission_denied", attacker)
    assert unknown_user["reason"] == "sslvpn_login_unknown_user"
    with pytest.raises(ValueError):
        vpn_login(ctx, mfg, person.sam, attacker, "CN", T, False)


def test_cloud_signin_success_and_failure(ctx, world, T):
    person = world.client("law").people[0]
    country, city = geolocate(person.home_ip)
    ok = cloud_signin(ctx, person, T, person.home_ip, country, city, mfa="Mobile app notification")
    attacker = external_ip(Random(6), country="NG")
    bad = cloud_signin(ctx, person, T, attacker, *geolocate(attacker), success=False)
    for group in (ok, bad):
        assert_valid(group)
    good, failed = parse_fields(ok.events[0]), parse_fields(bad.events[0])
    assert (good["properties.status.errorCode"], good["properties.userPrincipalName"]) == ("0", person.upn)
    assert (good["properties.location.countryOrRegion"], good["properties.location.city"]) == (country, city)
    assert (good["properties.userId"], good["properties.conditionalAccessStatus"]) == (ctx.object_id(person), "success")
    assert (failed["properties.status.errorCode"], failed["properties.status.failureReason"]) == ("50126", ENTRA_ERRORS[50126])
    assert (failed["properties.ipAddress"], failed["properties.conditionalAccessStatus"]) == (attacker, "notApplied")
    assert good["properties.id"] != failed["properties.id"]
    with pytest.raises(ValueError):
        cloud_signin(ctx, person, T, attacker, country, city)
    with pytest.raises(ValueError):
        cloud_signin(ctx, person, T, person.home_ip, country, city, error_code=50126)


def test_signin_client_app_and_category(ctx, world, T):
    person = world.client("dental").people[0]
    where = (person.home_ip, *geolocate(person.home_ip))
    def signin(**kw):
        group = cloud_signin(ctx, person, T, *where, **kw)
        assert_valid(group)
        return parse_fields(group.events[0])
    assert signin()["properties.clientAppUsed"] == "Browser"
    assert signin(user_agent="BAV2ROPC", success=False)["properties.clientAppUsed"] == "Other clients"
    outlook = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)"
    assert signin(user_agent=outlook)["properties.clientAppUsed"] == "Mobile Apps and Desktop clients"
    assert signin(interactive=False)["category"] == "NonInteractiveUserSignInLogs"
    blocked = signin(success=False, error_code=53003)
    assert (blocked["properties.status.errorCode"], blocked["properties.conditionalAccessStatus"]) == ("53003", "failure")


def test_utm_hits(ctx, world, T):
    ws, mfg = workstation(world), world.client("mfg")
    blocked = web_filter_hit(ctx, ws, "https://invoice-share.example.net/doc/view", "Phishing", T)
    allowed = web_filter_hit(ctx, ws, "http://news.example.org/today", "News and Media", T, action="passthrough")
    app, attacker = world.host("MFG-APP01"), external_ip(Random(7), country="RU")
    ips = ips_hit(ctx, mfg, attacker, "RU", app, 443, LOG4J, T)
    for group in (blocked, allowed, ips):
        assert_valid(group)
        assert [e.sourcetype for e in group.events] == ["fortigate_utm"]
    b, a, i = (parse_fields(g.events[0]) for g in (blocked, allowed, ips))
    assert (b["subtype"], b["url"], b["hostname"], b["catdesc"], b["action"]) == (
        "webfilter", "https://invoice-share.example.net/doc/view", "invoice-share.example.net", "Phishing", "blocked")
    assert (b["srcip"], b["dstip"], b["dstport"], b["service"]) == (ws.ip, resolve(ctx, "invoice-share.example.net"), "443", "HTTPS")
    assert (a["action"], a["dstport"], a["catdesc"]) == ("passthrough", "80", "News and Media")
    assert (b["cat"], a["cat"]) == ("61", "36")
    assert (i["subtype"], i["attack"], i["srcip"], i["dstip"], i["dstport"], i["action"]) == ("ips", LOG4J, attacker, app.ip, "443", "dropped")
    assert i["severity"] == "critical"
    portal = parse_fields(ips_hit(ctx, mfg, attacker, "RU", None, 443,
                                  "Fortinet.FortiOS.SSL.VPN.Web.Portal.Pathname.Information.Disclosure", T).events[0])
    assert (portal["dstip"], portal["dstcountry"], portal["policyid"]) == (mfg.egress_ip, "United States", "0")
    with pytest.raises(ValueError):
        web_filter_hit(ctx, ws, "https://x.example.net/", "Not A Category", T)
    with pytest.raises(ValueError):
        ips_hit(ctx, mfg, attacker, "RU", app, 443, "Made.Up.Signature", T)


def test_resolve_is_stable_and_public(ctx, world, tz):
    from siemsim.actions.context import ActionContext, ProcessTable
    from siemsim.formats.records import RecordCounter

    other = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(1))
    address = resolve(ctx, "invoice-share.example.net")
    assert address == resolve(other, "invoice-share.example.net") != resolve(ctx, "other.example.net")
    assert geolocate(address) is not None
    countries = [geolocate(resolve(ctx, f"site{i}.example.com"))[0] for i in range(300)]
    assert set(countries) <= {"US", "CA", "GB", "DE", "NL", "FR"} and countries.count("US") >= 0.6 * len(countries)
    assert geolocate(resolve(ctx, "files.example.ru", country="RU"))[0] == "RU"


def test_m365_operation_shape(ctx, world, T):
    person = world.client("mfg").people[0]
    site = "https://ironvale.sharepoint.com/sites/Finance/Shared Documents/Q4.xlsx"
    group = m365_operation(ctx, person, T, "FileDownloaded", "SharePoint", person.home_ip, {"ObjectId": site})
    assert_valid(group)
    fields = parse_fields(group.events[0])
    assert (fields["Operation"], fields["UserId"], fields["ClientIP"], fields["RecordType"]) == (
        "FileDownloaded", person.upn, person.home_ip, "6")
    assert (fields["ObjectId"], fields["Workload"]) == (site, "SharePoint")
    with pytest.raises(ValueError):
        m365_operation(ctx, person, T, "NoSuchOperation", "Exchange", person.home_ip)
    with pytest.raises(ValueError):
        m365_operation(ctx, person, T, "FileDownloaded", "Exchange", person.home_ip)


def test_outbound_session_can_end_at_a_given_moment(ctx, world, T):
    """A caller that plans when the firewall logs a session's end gets that moment exactly, whatever the draws."""
    ws, ps = powershell(ctx, world, T)
    ends = T + timedelta(seconds=95, milliseconds=300)
    group = outbound_session(ctx, ws, resolve(ctx, SITE), 443, T, proc=ps, dns_name=SITE, ends=ends)
    assert_valid(group)
    dns, conn, fw = group.events
    assert T <= dns.time < conn.time < T + timedelta(milliseconds=101)
    assert fw.time == ends and parse_fields(fw)["duration"] == "95"
    for bad in (T, T - timedelta(seconds=5)):
        with pytest.raises(ValueError):
            outbound_session(ctx, ws, resolve(ctx, SITE), 443, T, proc=ps, ends=bad)


def test_vpn_tunnel_can_be_given_its_address_and_id(ctx, world, T):
    out = vpn_login(ctx, world.client("mfg"), "rmit-eroth", world.msp.egress_ip, "US", T, True,
                    tunnel_ip="10.212.134.205", tunnel_id=123456789)
    f = parse_fields(out.events[0])
    assert (f["tunnelip"], f["tunnelid"], f["remip"]) == ("10.212.134.205", "123456789", world.msp.egress_ip)


def test_vpn_logout_closes_the_tunnel(ctx, world, T):
    out = vpn_logout(ctx, world.client("mfg"), "rmit-eroth", world.msp.egress_ip, "US", T,
                     tunnel_ip="10.212.134.205", tunnel_id=123456789, duration=1820, sent=4_500_000, rcvd=61_000_000)
    assert_valid(out)
    (event,) = out.events
    f = parse_fields(event)
    assert event.sourcetype == "fortigate_event"
    assert (f["action"], f["logdesc"], f["tunnelid"], f["tunnelip"], f["user"], f["duration"], f["rcvdbyte"]) == (
        "tunnel-down", "SSL VPN tunnel down", "123456789", "10.212.134.205", "rmit-eroth", "1820", "61000000")


def test_tunnel_session_logs_vpn_user_traffic(ctx, world, T):
    mfg = world.client("mfg")
    server = world.host("MFG-APP01")
    ends = T + timedelta(minutes=31, seconds=4)
    out = tunnel_session(ctx, mfg, "rmit-eroth", "10.212.134.205", server, 3389, T, ends)
    assert_valid(out)
    (event,) = out.events
    f = parse_fields(event)
    assert event.time == ends and f["duration"] == "1864"
    assert (f["srcintf"], f["dstintf"], f["srcip"], f["dstip"], f["dstport"], f["service"], f["action"],
            f["user"]) == ("ssl.root", "internal", "10.212.134.205", server.ip, "3389", "RDP", "close", "rmit-eroth")
    assert int(f["rcvdbyte"]) > int(f["sentbyte"])  # the screen comes back; keystrokes go out
    sized = parse_fields(tunnel_session(ctx, mfg, "rmit-eroth", "10.212.134.205", server, 3389, T, ends,
                                        sent=2_100_000, rcvd=48_000_000).events[0])
    assert (sized["sentbyte"], sized["rcvdbyte"]) == ("2100000", "48000000")  # a caller that totals the tunnel


def test_local_deny_logs_probes_of_the_firewall_itself(ctx, world, T):
    scanner = world.host("MFG-SCAN01")
    out = local_deny(ctx, world.client("mfg"), scanner.ip, [21, 23, 161, 3389, 8443], T)
    assert_valid(out)
    fields = [parse_fields(e) for e in out.events]
    assert [f["dstport"] for f in fields] == ["21", "23", "161", "3389", "8443"]
    assert {(f["subtype"], f["action"], f["policyid"], f["srcip"], f["dstip"]) for f in fields} == {
        ("local", "deny", "0", scanner.ip, "10.40.0.1")}
    assert [f["proto"] for f in fields] == ["6", "6", "17", "6", "6"]  # SNMP probes go over UDP


def test_m365_operation_can_land_in_another_tenant(ctx, world, T):
    dental = world.client("dental")
    tech = world.msp.people[0]
    new = next(p for p in dental.people if p.hired)
    out = m365_operation(ctx, tech, T, "Add user.", "AzureActiveDirectory", world.msp.egress_ip,
                         {"ObjectId": new.upn}, tenant=dental)
    assert_valid(out)
    (event,) = out.events
    f = parse_fields(event)
    assert (event.client, event.host, f["OrganizationId"], f["UserId"], f["ObjectId"]) == (
        "dental", dental.domain, dental.tenant_id, tech.upn, new.upn)
