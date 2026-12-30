"""Network activity as the firewall and Sysmon see it: sessions, VPN logins, web filtering and IPS.

The firewall logs each session once, when it ends (MSPs log that way to save volume), so a traffic log is
stamped `duration` seconds after the connection's Sysmon events.

Every host's Sysmon filters network events the way the widely shared community configuration
(SwiftOnSecurity's sysmon-config) does: a connection is logged when the program runs from a user-writable
folder, is one of the built-in tools attackers favour, or uses a remote-access or proxy port; DNS queries are
logged except for Microsoft's own domains, CDNs and local names. Browsers, Office and Teams connect unlogged.
"""
from __future__ import annotations

import ipaddress
import zlib
from datetime import datetime, timedelta
from random import Random
from typing import Any
from urllib.parse import urlsplit

from siemsim.actions.context import ActionContext, ProcInfo, group
from siemsim.formats.event import Event, EventGroup
from siemsim.formats.fortigate import render_fortigate
from siemsim.formats.schemas import FORTIGUARD_CATEGORIES, IPS_SIGNATURES, SYSMON
from siemsim.formats.winxml import render_sysmon
from siemsim.world.addresses import external_ip, geolocate
from siemsim.world.model import Client, Host

SVCHOST = r"C:\Windows\System32\svchost.exe"
LAN, WAN, TUNNEL = "internal", "wan1", "ssl.root"
OUTBOUND_POLICY, INBOUND_POLICY, VPN_POLICY = 4, 7, 9
# FortiGate's predefined service for each destination port; other ports show as tcp/<port>.
SERVICES = {21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP",
            143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 993: "IMAPS", 995: "POP3S",
            161: "SNMP", 1433: "MS-SQL", 3306: "MYSQL", 3389: "RDP", 5900: "VNC"}
UDP_SERVICES = frozenset({"DNS", "NTP", "SNMP"})
# Port names as Sysmon writes them (the Windows services file).
PORT_NAMES = {22: "ssh", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos", 123: "ntp", 389: "ldap", 443: "https",
              445: "microsoft-ds", 3389: "ms-wbt-server"}
UDP_TIMEOUT = 180  # seconds a UDP session lingers before the firewall closes and logs it
VPN_GROUP = "SSLVPN-Users"
# Where ordinary websites are hosted, by country: a seeded draw, so a hostname always gets the same address.
SITE_COUNTRIES = {"US": 75, "CA": 6, "GB": 5, "DE": 5, "NL": 5, "FR": 4}

SYSMON_NETWORK_FOLDERS = ("c:\\users\\", "c:\\programdata\\", "c:\\windows\\temp\\")
SYSMON_NETWORK_IMAGES = frozenset({
    "at.exe", "bitsadmin.exe", "certutil.exe", "cmd.exe", "cscript.exe", "java.exe", "mshta.exe", "msiexec.exe",
    "net.exe", "net1.exe", "notepad.exe", "powershell.exe", "pwsh.exe", "qwinsta.exe", "reg.exe", "regsvr32.exe",
    "rundll32.exe", "sc.exe", "wmic.exe", "wscript.exe", "psexec.exe", "psexesvc.exe", "nltest.exe"})
SYSMON_NETWORK_PORTS = frozenset({22, 23, 25, 142, 444, 1080, 1723, 3128, 3389, 5800, 5900, 8080, 9001, 9030})
SYSMON_NETWORK_SKIP = frozenset({"onedrive.exe", "msmpeng.exe"})  # Defender runs from C:\ProgramData but is excluded
SYSMON_DNS_SKIP = (
    ".microsoft.com", ".microsoftonline.com", ".microsoftonline-p.com", ".msauth.net", ".msftauth.net", ".office.com",
    ".office.net", ".office365.com", ".outlook.com", ".live.com", ".windows.com", ".windows.net",
    ".windowsupdate.com", ".msftconnecttest.com", ".msftncsi.com", ".msedge.net", ".azureedge.net", ".azurefd.net",
    ".bing.com", ".sharepoint.com", ".skype.com", ".lync.com", ".svc.ms", ".akamaiedge.net", ".akamaized.net",
    ".digicert.com", ".arpa", ".local")


def sysmon_logs_connection(image: str, dst_port: int) -> bool:
    """Whether the community Sysmon configuration logs a network connection (event 3) by this program."""
    path = image.lower()
    name = path.rsplit("\\", 1)[-1]
    if name in SYSMON_NETWORK_SKIP:
        return False
    return path.startswith(SYSMON_NETWORK_FOLDERS) or name in SYSMON_NETWORK_IMAGES or dst_port in SYSMON_NETWORK_PORTS


def sysmon_logs_query(name: str) -> bool:
    """Whether the community Sysmon configuration logs a DNS query (event 22) for this name."""
    return not ("." + name.lower().rstrip(".")).endswith(SYSMON_DNS_SKIP)


def country_of(ip: str, code: str | None = None) -> str:
    """The country of a public address the world knows; `code`, if given, must agree with it."""
    located = geolocate(ip)
    if located is None:
        raise ValueError(f"{ip} is not a public address the world knows; draw one with external_ip")
    if code is not None and code != located[0]:
        raise ValueError(f"{ip} is in {located[0]}, not {code}")
    return located[0]


def resolve(ctx: ActionContext, hostname: str, country: str | None = None) -> str:
    """The address an internet hostname resolves to: a hosting address, the same every time. Ordinary sites are
    hosted in the US and Western Europe; pass `country` for one hosted elsewhere."""
    rng = Random(f"{ctx.world.seed}:dns:{hostname.lower()}")
    country = country or rng.choices(list(SITE_COUNTRIES), weights=list(SITE_COUNTRIES.values()))[0]
    return external_ip(rng, country=country, kind="hosting")


def service_for(port: int) -> str:
    return SERVICES.get(port, f"tcp/{port}")


def _sizes(ctx: ActionContext, udp: bool, action: str, sent: int | None, rcvd: int | None,
           duration: int | None) -> tuple[int, int, int]:
    """Bytes sent, bytes received and seconds: the caller's values, else typical ones for the session."""
    if action == "deny":
        typical = (0, 0, 0)
    elif udp:
        typical = (ctx.rng.randint(58, 90), ctx.rng.randint(90, 320), UDP_TIMEOUT)
    else:
        typical = (ctx.rng.randint(700, 24_000), ctx.rng.randint(1_500, 420_000), ctx.rng.randint(1, 90))
    return (typical[0] if sent is None else sent, typical[1] if rcvd is None else rcvd,
            typical[2] if duration is None else duration)


def _logged_action(action: str, udp: bool) -> str:
    """The firewall logs an allowed TCP session that ended normally as "close"; UDP sessions stay "accept"."""
    return "close" if action == "accept" and not udp else action


def _packets(nbytes: int) -> int:
    return 0 if nbytes == 0 else max(1, round(nbytes / 1100))


SESSION_COUNTER = "session"  # the RecordCounter channel each firewall numbers its sessions with


def _session_id(ctx: ActionContext, client: Client) -> int:
    """Session IDs climb on each firewall, with gaps for the sessions nobody logged."""
    base = 40_000_000 + zlib.crc32(client.firewall.encode()) % 400_000_000
    return base + ctx.records.next(client.firewall, SESSION_COUNTER) * 13 + ctx.rng.randrange(13)


def _fortigate(ctx: ActionContext, client: Client, at: datetime, kind: str, fields: dict[str, Any]) -> Event:
    return render_fortigate(at, client, ctx.tz, kind, fields)


def _volume(sent: int, rcvd: int, duration: int) -> dict[str, int]:
    return {"duration": duration, "sentbyte": sent, "rcvdbyte": rcvd, "sentpkt": _packets(sent),
            "rcvdpkt": _packets(rcvd)}


def outbound_session(ctx: ActionContext, src_host: Host, dst_ip: str, dst_port: int, at: datetime, *,
                     proc: ProcInfo | None = None, dns_name: str | None = None, dst_country: str | None = None,
                     service: str | None = None, sent: int | None = None, rcvd: int | None = None,
                     duration: int | None = None, action: str = "accept", ends: datetime | None = None) -> EventGroup:
    """An inside host connects to the internet: Sysmon 22 (with dns_name) and 3 on a logging host, as far as the
    Sysmon filter logs them, then the firewall's traffic log at session end. The destination's country comes
    from its address. With `ends`, the firewall logs the end at that moment and the duration follows from it."""
    if ends is not None:
        if ends < at + timedelta(seconds=1):
            raise ValueError("a session ends at least a second after it starts")
        duration = int((ends - at).total_seconds())
    if not ipaddress.ip_address(dst_ip).is_global:
        raise ValueError(f"{dst_ip} is not on the internet; an outbound session leaves through the firewall's NAT")
    country_of(dst_ip, dst_country)
    client = ctx.client_of(src_host)
    service = service or service_for(dst_port)
    udp = service in UDP_SERVICES
    sent, rcvd, duration = _sizes(ctx, udp, action, sent, rcvd, duration)
    src_port = ctx.rng.randint(49152, 65535)
    start = at + timedelta(milliseconds=ctx.rng.randint(0, 40))
    events = []
    if src_host.logs_endpoint:
        proc = proc or ctx.procs.service(src_host, SVCHOST)
        if dns_name and sysmon_logs_query(dns_name):
            events.append(render_sysmon(start, src_host, 22, ctx.record(src_host, SYSMON), {
                "ProcessGuid": proc.guid, "ProcessId": str(proc.pid), "QueryName": dns_name,
                "QueryResults": f"::ffff:{dst_ip};", "Image": proc.image, "User": proc.user}))
            start += timedelta(milliseconds=ctx.rng.randint(4, 60))
        if sysmon_logs_connection(proc.image, dst_port):
            events.append(render_sysmon(start, src_host, 3, ctx.record(src_host, SYSMON), {
                "ProcessGuid": proc.guid, "ProcessId": str(proc.pid), "Image": proc.image, "User": proc.user,
                "Protocol": "udp" if udp else "tcp", "Initiated": "true", "SourceIp": src_host.ip,
                "SourceHostname": src_host.fqdn, "SourcePort": str(src_port), "DestinationIp": dst_ip,
                "DestinationPort": str(dst_port), "DestinationPortName": PORT_NAMES.get(dst_port, "-")}))
    denied = action == "deny"
    nat = {"trandisp": "noop"} if denied else {"trandisp": "snat", "transip": client.egress_ip, "transport": src_port}
    end = ends or start + timedelta(seconds=duration, milliseconds=ctx.rng.randint(1, 900))
    events.append(_fortigate(ctx, client, end, "traffic", {
        "subtype": "forward", "srcip": src_host.ip, "srcport": src_port, "srcintf": LAN, "srcintfrole": "lan",
        "dstip": dst_ip, "dstport": dst_port, "dstintf": WAN, "dstintfrole": "wan",
        "sessionid": _session_id(ctx, client), "proto": 17 if udp else 6, "action": _logged_action(action, udp),
        "policyid": 0 if denied else OUTBOUND_POLICY, "policytype": "policy", "service": service, **nat,
        **_volume(sent, rcvd, duration)}))
    return group(events)


def inbound_session(ctx: ActionContext, client: Client, src_ip: str, src_country: str, dst_host: Host | None,
                    dst_port: int, at: datetime, action: str, *, sent: int | None = None, rcvd: int | None = None,
                    duration: int | None = None) -> EventGroup:
    """An internet address connects to the client's egress address. With no inside server the firewall itself
    denies it; with one, a port forward carries it to the server, which the log names as tranip. The firewall logs
    the session when it ends: at `at` plus its duration, the caller's or a typical one."""
    country_of(src_ip, src_country)
    service = service_for(dst_port)
    udp = service in UDP_SERVICES
    fields: dict[str, Any] = {"srcip": src_ip, "srcport": ctx.rng.randint(1024, 65535), "srcintf": WAN,
                              "srcintfrole": "wan", "dstip": client.egress_ip, "dstport": dst_port}
    if dst_host is None:
        if action != "deny":
            raise ValueError("with no inside server the session ends at the firewall, which logs only denials")
        sent, rcvd, duration = _sizes(ctx, udp, action, None, None, None)
        fields |= {"subtype": "local", "dstintf": "root", "dstintfrole": "undefined",
                   "sessionid": _session_id(ctx, client), "proto": 17 if udp else 6, "action": action, "policyid": 0,
                   "policytype": "local-in-policy", "service": service}
    else:
        sent, rcvd, duration = _sizes(ctx, udp, action, sent, rcvd, duration)
        fields |= {"subtype": "forward", "dstintf": LAN, "dstintfrole": "lan", "sessionid": _session_id(ctx, client),
                   "proto": 17 if udp else 6, "action": _logged_action(action, udp), "policyid": INBOUND_POLICY,
                   "policytype": "policy",
                   "service": service, "trandisp": "dnat", "tranip": dst_host.ip, "tranport": dst_port}
    end = at + timedelta(seconds=duration, milliseconds=ctx.rng.randint(1, 900))
    return group([_fortigate(ctx, client, end, "traffic", {**fields, **_volume(sent, rcvd, duration)})])


def vpn_login(ctx: ActionContext, client: Client, account: str, src_ip: str, src_country: str, at: datetime,
              success: bool, *, tunnel_ip: str | None = None, tunnel_id: int | None = None) -> EventGroup:
    """An SSL VPN login: the tunnel comes up, or the login fails for a wrong password or an unknown user. Pass
    the tunnel's address and ID to follow the session afterwards (tunnel_session, vpn_logout)."""
    country_of(src_ip, src_country)
    if success:
        fields: dict[str, Any] = {
            "subtype": "vpn", "action": "tunnel-up", "tunneltype": "ssl-tunnel",
            "tunnelid": tunnel_id or ctx.rng.randint(100_000_000, 2_000_000_000), "remip": src_ip,
            "tunnelip": tunnel_ip or f"10.212.134.{ctx.rng.randint(200, 210)}", "user": account, "group": VPN_GROUP,
            "dst_host": "N/A", "reason": "N/A", "msg": "SSL tunnel established"}
    else:
        known = any(p.sam.lower() == account.lower() for p in client.people)
        fields = {"subtype": "vpn", "action": "ssl-login-fail", "tunneltype": "ssl-web", "tunnelid": 0,
                  "remip": src_ip, "user": account, "group": "N/A", "dst_host": "N/A",
                  "reason": "sslvpn_login_permission_denied" if known else "sslvpn_login_unknown_user",
                  "msg": "SSL user failed to logged in"}
    return group([_fortigate(ctx, client, ctx.times(at, 1)[0], "event", fields)])


def vpn_logout(ctx: ActionContext, client: Client, account: str, src_ip: str, src_country: str, at: datetime, *,
               tunnel_ip: str, tunnel_id: int, duration: int, sent: int, rcvd: int) -> EventGroup:
    """The user disconnects and the SSL VPN tunnel goes down, logging how long it was up and what it carried."""
    country_of(src_ip, src_country)
    return group([_fortigate(ctx, client, ctx.times(at, 1)[0], "event", {
        "subtype": "vpn", "action": "tunnel-down", "tunneltype": "ssl-tunnel", "tunnelid": tunnel_id,
        "remip": src_ip, "tunnelip": tunnel_ip, "user": account, "group": VPN_GROUP, "dst_host": "N/A",
        "reason": "N/A", "duration": duration, "sentbyte": sent, "rcvdbyte": rcvd, "msg": "SSL tunnel shutdown"})])


def tunnel_session(ctx: ActionContext, client: Client, account: str, tunnel_ip: str, dst_host: Host, dst_port: int,
                   at: datetime, ends: datetime, *, sent: int | None = None, rcvd: int | None = None) -> EventGroup:
    """An SSL VPN user's session from their tunnel address to an inside server, logged when it closes. Remote
    Desktop sends keystrokes and receives the screen, so most bytes come back."""
    duration = round((ends - at).total_seconds())
    if duration < 0:
        raise ValueError("the session ends before it starts")
    sent = sent if sent is not None else duration * ctx.rng.randint(400, 2_500) + ctx.rng.randint(2_000, 9_000)
    rcvd = rcvd if rcvd is not None else duration * ctx.rng.randint(6_000, 40_000) + ctx.rng.randint(20_000, 90_000)
    return group([_fortigate(ctx, client, ends, "traffic", {
        "subtype": "forward", "srcip": tunnel_ip, "srcport": ctx.rng.randint(49152, 65535), "srcintf": TUNNEL,
        "srcintfrole": "undefined", "dstip": dst_host.ip, "dstport": dst_port, "dstintf": LAN, "dstintfrole": "lan",
        "sessionid": _session_id(ctx, client), "proto": 6, "action": "close", "policyid": VPN_POLICY,
        "policytype": "policy", "service": service_for(dst_port), "trandisp": "noop", "user": account,
        "group": VPN_GROUP, **_volume(sent, rcvd, duration)})])


def gateway_ip(client: Client) -> str:
    """The firewall's inside address: the first host address of the client's network."""
    return str(next(ipaddress.ip_network(client.subnet).hosts()))


def local_deny(ctx: ActionContext, client: Client, src_ip: str, ports: list[int], at: datetime) -> EventGroup:
    """An inside address probes the firewall's own inside address, port by port, and the local-in policy denies
    each probe: what a network scanner sweeping the gateway leaves in the firewall log."""
    events = []
    for port, moment in zip(ports, ctx.times(at, len(ports))):
        udp = service_for(port) in UDP_SERVICES
        events.append(_fortigate(ctx, client, moment, "traffic", {
            "subtype": "local", "srcip": src_ip, "srcport": ctx.rng.randint(32768, 60999), "srcintf": LAN,
            "srcintfrole": "lan", "dstip": gateway_ip(client), "dstport": port, "dstintf": "root",
            "dstintfrole": "undefined", "sessionid": _session_id(ctx, client), "proto": 17 if udp else 6,
            "action": "deny", "policyid": 0, "policytype": "local-in-policy", "service": service_for(port),
            **_volume(0, 0, 0)}))
    return group(events)


def web_filter_hit(ctx: ActionContext, src_host: Host, url: str, category: str, at: datetime,
                   action: str = "blocked") -> EventGroup:
    """The web filter blocks or passes a request by FortiGuard category. The URL's host resolves with resolve()."""
    if category not in FORTIGUARD_CATEGORIES:
        raise ValueError(f"unknown FortiGuard category {category!r}")
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"{url!r} has no host name")
    https = parts.scheme == "https"
    client = ctx.client_of(src_host)
    blocked = action == "blocked"
    return group([_fortigate(ctx, client, ctx.times(at, 1)[0], "utm", {
        "subtype": "webfilter", "policyid": OUTBOUND_POLICY, "sessionid": _session_id(ctx, client),
        "srcip": src_host.ip, "srcport": ctx.rng.randint(49152, 65535), "srcintf": LAN, "srcintfrole": "lan",
        "dstip": resolve(ctx, parts.hostname), "dstport": parts.port or (443 if https else 80), "dstintf": WAN,
        "dstintfrole": "wan", "proto": 6, "service": "HTTPS" if https else "HTTP", "hostname": parts.hostname,
        "profile": "default", "action": action, "reqtype": "direct", "url": url,
        "sentbyte": ctx.rng.randint(380, 900), "rcvdbyte": 0 if blocked else ctx.rng.randint(1_200, 90_000),
        "direction": "outgoing",
        "msg": "URL belongs to a denied category in policy" if blocked else "URL belongs to an allowed category in policy",
        "method": "domain", "cat": FORTIGUARD_CATEGORIES[category], "catdesc": category})])


def ips_hit(ctx: ActionContext, client: Client, src_ip: str, src_country: str, dst_host: Host | None, dst_port: int,
            signature: str, at: datetime, action: str = "dropped") -> EventGroup:
    """An IPS signature fires on inbound traffic to an inside server, or to the firewall itself (no dst_host)."""
    if signature not in IPS_SIGNATURES:
        raise ValueError(f"unknown IPS signature {signature!r}")
    country_of(src_ip, src_country)
    attack_id, severity, family = IPS_SIGNATURES[signature]
    return group([_fortigate(ctx, client, ctx.times(at, 1)[0], "utm", {
        "subtype": "ips", "severity": severity, "srcip": src_ip, "srcport": ctx.rng.randint(1024, 65535),
        "srcintf": WAN, "srcintfrole": "wan", "dstip": dst_host.ip if dst_host else client.egress_ip,
        "dstport": dst_port, "dstintf": LAN if dst_host else "root", "dstintfrole": "lan" if dst_host else "undefined",
        "sessionid": _session_id(ctx, client), "action": action, "proto": 6, "service": service_for(dst_port),
        "policyid": INBOUND_POLICY if dst_host else 0, "attack": signature, "attackid": attack_id,
        "profile": "default", "ref": f"http://www.fortinet.com/ids/VID{attack_id}",
        "incidentserialno": ctx.rng.randint(100_000_000, 2_000_000_000), "msg": f"{family}: {signature}"})])
