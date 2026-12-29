"""Search-time fields from the bundled Splunk app: the names detections and debriefs search on.

Every run sends fresh events (new record numbers, session IDs and record IDs), so earlier runs' data in
Splunk can't make a broken extraction pass.
"""
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from random import Random
from zoneinfo import ZoneInfo

import pytest

from siemsim.formats.entra import Signin, render_signin
from siemsim.formats.event import Event
from siemsim.formats.fortigate import render_fortigate
from siemsim.formats.o365 import render_audit
from siemsim.formats.schemas import ENTRA_ERRORS
from siemsim.formats.validate import parse_fields, validate
from siemsim.formats.winxml import render_powershell, render_security, render_sysmon
from siemsim.world.addresses import external_ip, geolocate

pytestmark = pytest.mark.splunk

RUN = Random()
RID = RUN.randrange(10**8, 9 * 10**8)
SID = RUN.randrange(10**8, 9 * 10**8)
SIGNIN_ID, AUDIT_ID = str(uuid.UUID(int=RUN.getrandbits(128), version=4)), str(uuid.UUID(int=RUN.getrandbits(128), version=4))
TZ = ZoneInfo("America/Chicago")
NOW = datetime.now(timezone.utc).replace(microsecond=RUN.randrange(10**6))
EXCHANGE_ONLINE = "52.96.128.45"
ATTACKER = external_ip(Random(RID), country="NL")
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
LSASS = r"C:\Windows\system32\lsass.exe"


@dataclass(frozen=True)
class Sample:
    name: str
    build: Callable[..., Event]
    find: Callable[..., str]
    expected: Callable[..., dict[str, str]]
    client: str = "mfg"


def workstation(world):
    return next(h for h in world.client("mfg").hosts if h.kind == "workstation" and h.logs_endpoint)


def owner(world):
    return world.person(workstation(world).primary_user)


def subject(person, logon_id="0x3e1f9a2"):
    return {"SubjectUserSid": f"S-1-5-21-3623811015-3361044348-30300820-{1000 + len(person.sam)}",
            "SubjectUserName": person.sam, "SubjectDomainName": "IRONVALE", "SubjectLogonId": logon_id}


def logon(world, event_id):
    ws, person = workstation(world), owner(world)
    data = {"SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0",
            "TargetUserSid": "S-1-5-21-3623811015-3361044348-30300820-1013", "TargetUserName": person.sam,
            "TargetDomainName": "IRONVALE", "LogonType": "3", "LogonProcessName": "NtLmSsp ",
            "AuthenticationPackageName": "NTLM", "WorkstationName": ws.name, "IpAddress": ws.ip, "IpPort": "51544"}
    if event_id == 4624:
        data.update(TargetLogonId="0x3e1f9a2", LmPackageName="NTLM V2", KeyLength="128")
    else:
        data.update(Status="0xc000006d", FailureReason="%%2313", SubStatus="0xc000006a", LmPackageName="-")
    return render_security(NOW, world.host("MFG-FS01"), event_id, RID + event_id % 100, data)


def xml_find(index, host, channel, offset):
    return lambda world: f'index={index} host="{host(world)}" source="XmlWinEventLog:{channel}" EventRecordID={RID + offset}'


def logon_expected(action):
    return lambda world: {"EventCode": "4624" if action == "success" else "4625", "user": owner(world).sam,
                          "src_ip": workstation(world).ip, "dest": "MFG-FS01", "Logon_Type": "3", "action": action}


def process_4688(world):
    ws, person = workstation(world), owner(world)
    return render_security(NOW, ws, 4688, RID + 88, {
        **subject(person), "NewProcessId": "0x1a2c", "NewProcessName": POWERSHELL, "TokenElevationType": "%%1938",
        "ProcessId": "0x10f4", "CommandLine": 'powershell.exe -NoProfile -Command "Get-ChildItem C:\\Users > C:\\Temp\\u.txt"',
        "ParentProcessName": r"C:\Windows\explorer.exe", "MandatoryLabel": "S-1-16-8192"})


def sysmon(world, event_id, data):
    person = owner(world)
    common = {"ProcessGuid": "{6c5c9d2e-1f00-675a-2a01-000000001a00}", "ProcessId": "6700",
              "Image": r"C:\Windows\System32\cmd.exe", "User": f"IRONVALE\\{person.sam}"}
    return render_sysmon(NOW, workstation(world), event_id, RID + 100 + event_id, {**common, **data})


def sysmon_1(world):
    return sysmon(world, 1, {
        "FileVersion": "10.0.22621.3672", "Description": "Windows Command Processor", "Product": "Microsoft Windows",
        "Company": "Microsoft Corporation", "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c whoami & hostname",
        "CurrentDirectory": "C:\\Users\\Public\\", "LogonGuid": "{6c5c9d2e-1d2e-675a-e2f9-3e0300000000}",
        "LogonId": "0x33ef9e2", "TerminalSessionId": "1", "IntegrityLevel": "Medium",
        "Hashes": "SHA256=4D89FC34D5F0F9BABD022271C585A9477BF41E834E46B991DEAA0530FDB25E22",
        "ParentProcessGuid": "{6c5c9d2e-1e9a-675a-9c00-000000001a00}", "ParentProcessId": "5120",
        "ParentImage": WINWORD, "ParentCommandLine": f'"{WINWORD}" /n "C:\\Users\\Public\\invoice.docm"',
        "ParentUser": f"IRONVALE\\{owner(world).sam}"})


def sysmon_3(world):
    ws = workstation(world)
    return sysmon(world, 3, {"Protocol": "tcp", "Initiated": "true", "SourceIp": ws.ip, "SourcePort": "51544",
                             "DestinationIp": EXCHANGE_ONLINE, "DestinationPort": "443"})


def sysmon_10(world):
    return render_sysmon(NOW, workstation(world), 10, RID + 110, {
        "SourceProcessGUID": "{6c5c9d2e-1f00-675a-2a01-000000001a00}", "SourceProcessId": "6700",
        "SourceThreadId": "6704", "SourceImage": r"C:\Users\Public\svc.exe",
        "TargetProcessGUID": "{6c5c9d2e-0a10-675a-0c00-000000000a00}", "TargetProcessId": "684", "TargetImage": LSASS,
        "GrantedAccess": "0x1010", "CallTrace": r"C:\Windows\SYSTEM32\ntdll.dll+9d4c4|UNKNOWN(00007FF8A1B2C3D4)",
        "SourceUser": f"IRONVALE\\{owner(world).sam}", "TargetUser": "NT AUTHORITY\\SYSTEM"})


def kerberos_preauth_failure(world):
    ws, person = workstation(world), owner(world)
    return render_security(NOW, world.host("MFG-DC01"), 4771, RID + 71, {
        "TargetUserName": person.sam, "TargetSid": "S-1-5-21-3623811015-3361044348-30300820-1013",
        "ServiceName": "krbtgt/IRONVALE", "TicketOptions": "0x40810010", "Status": "0x18", "PreAuthType": "2",
        "IpAddress": f"::ffff:{ws.ip}", "IpPort": "51544"})


def log_cleared(world):
    return render_security(NOW, world.host("MFG-FS01"), 1102, RID + 2, subject(owner(world)))


def fortigate(world, kind, fields):
    return render_fortigate(NOW, world.client("mfg"), TZ, kind, fields)


def traffic(world):
    ws, mfg = workstation(world), world.client("mfg")
    return fortigate(world, "traffic", {
        "subtype": "forward", "srcip": ws.ip, "srcport": 51544, "srcintf": "internal", "srcintfrole": "lan",
        "dstip": EXCHANGE_ONLINE, "dstport": 443, "dstintf": "wan1", "dstintfrole": "wan", "sessionid": SID,
        "proto": 6, "action": "close", "policyid": 4, "policytype": "policy", "service": "HTTPS", "trandisp": "snat",
        "transip": mfg.egress_ip, "transport": 51544, "duration": 62, "sentbyte": 4410, "rcvdbyte": 38211,
        "sentpkt": 21, "rcvdpkt": 33})


def denied(world):
    return fortigate(world, "traffic", {
        "subtype": "local", "srcip": ATTACKER, "srcport": 50123, "srcintf": "wan1", "srcintfrole": "wan",
        "dstip": world.client("mfg").egress_ip, "dstport": 3389, "dstintf": "root", "dstintfrole": "undefined",
        "sessionid": SID + 1, "proto": 6, "action": "deny", "policyid": 0, "policytype": "local-in-policy",
        "service": "RDP", "duration": 0, "sentbyte": 0, "rcvdbyte": 0, "sentpkt": 0, "rcvdpkt": 0})


def vpn_failure(world):
    return fortigate(world, "event", {
        "subtype": "vpn", "action": "ssl-login-fail", "tunneltype": "ssl-web", "tunnelid": 0, "remip": ATTACKER,
        "user": owner(world).sam, "group": "N/A", "dst_host": "N/A", "reason": "sslvpn_login_permission_denied",
        "msg": "SSL user failed to logged in"})


def web_block(world):
    ws = workstation(world)
    return fortigate(world, "utm", {
        "subtype": "webfilter", "policyid": 4, "sessionid": SID + 2, "srcip": ws.ip, "srcport": 51577,
        "srcintf": "internal", "srcintfrole": "lan", "dstip": ATTACKER, "dstport": 443, "dstintf": "wan1",
        "dstintfrole": "wan", "proto": 6, "service": "HTTPS", "hostname": "invoice-share.example.net",
        "profile": "default", "action": "blocked", "reqtype": "direct", "url": "https://invoice-share.example.net/doc",
        "sentbyte": 517, "rcvdbyte": 0, "direction": "outgoing", "msg": "URL belongs to a denied category in policy",
        "method": "domain", "cat": 26, "catdesc": "Malicious Websites"})


def ips_drop(world):
    app = world.host("MFG-APP01")
    return fortigate(world, "utm", {
        "subtype": "ips", "severity": "critical", "srcip": ATTACKER, "srcport": 50999, "srcintf": "wan1",
        "srcintfrole": "wan", "dstip": app.ip, "dstport": 443, "dstintf": "internal", "dstintfrole": "lan",
        "sessionid": SID + 3, "action": "dropped", "proto": 6, "service": "HTTPS", "policyid": 7,
        "attack": "Apache.Log4j.Error.Log.Remote.Code.Execution", "attackid": 51006, "profile": "default",
        "ref": "http://www.fortinet.com/ids/VID51006", "incidentserialno": 151613398,
        "msg": "applications3: Apache.Log4j.Error.Log.Remote.Code.Execution"})


def signin(world):
    person = owner(world)
    country, city = geolocate(ATTACKER)
    return render_signin(NOW, world.client("mfg"), Signin(
        person.upn, person.display_name, "9c1f4c1e-3f5d-4b7e-a0a9-6a2f3e1d7b21", ATTACKER, country, city,
        "Office 365 Exchange Online", "Browser", 50126, ENTRA_ERRORS[50126], None, "notApplied", True,
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        SIGNIN_ID, str(uuid.UUID(int=RID, version=4))))


def inbox_rule(world):
    person = owner(world)
    return render_audit(NOW, world.client("mfg"), "New-InboxRule", "Exchange", person.upn, f"{ATTACKER}:50123", 1, {
        "Id": AUDIT_ID, "ObjectId": f"{person.upn}\\.",
        "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "ForwardTo", "Value": "ap-desk@proton.me"}]})


def eventtime(event):
    return parse_fields(event)["eventtime"]


def ws_name(world):
    return workstation(world).name


SAMPLES = [
    Sample("win_4624", lambda w: logon(w, 4624), xml_find("wineventlog", lambda w: "MFG-FS01", "Security", 24),
           logon_expected("success")),
    Sample("win_4625", lambda w: logon(w, 4625), xml_find("wineventlog", lambda w: "MFG-FS01", "Security", 25),
           logon_expected("failure")),
    Sample("win_4688", lambda w: process_4688(w), xml_find("wineventlog", ws_name, "Security", 88),
           lambda w: {"EventCode": "4688", "signature_id": "4688", "process_name": "powershell.exe",
                      "process": 'powershell.exe -NoProfile -Command "Get-ChildItem C:\\Users > C:\\Temp\\u.txt"',
                      "parent_process_name": "explorer.exe", "process_path": POWERSHELL, "user": owner(w).sam,
                      "dest": ws_name(w)}),
    Sample("win_4771", lambda w: kerberos_preauth_failure(w), xml_find("wineventlog", lambda w: "MFG-DC01", "Security", 71),
           lambda w: {"EventCode": "4771", "user": owner(w).sam, "src_ip": workstation(w).ip, "action": "failure",
                      "dest": "MFG-DC01"}),
    Sample("win_1102", lambda w: log_cleared(w), xml_find("wineventlog", lambda w: "MFG-FS01", "Security", 2),
           lambda w: {"EventCode": "1102", "user": owner(w).sam, "dest": "MFG-FS01"}),
    Sample("sysmon_1", lambda w: sysmon_1(w),
           xml_find("sysmon", ws_name, "Microsoft-Windows-Sysmon/Operational", 101),
           lambda w: {"EventCode": "1", "process_name": "cmd.exe", "process": "cmd.exe /c whoami & hostname",
                      "parent_process_name": "WINWORD.EXE", "process_path": r"C:\Windows\System32\cmd.exe",
                      "user": owner(w).sam, "dest": ws_name(w)}),
    Sample("sysmon_3", lambda w: sysmon_3(w), xml_find("sysmon", ws_name, "Microsoft-Windows-Sysmon/Operational", 103),
           lambda w: {"EventCode": "3", "dest_ip": EXCHANGE_ONLINE, "dest_port": "443", "src_ip": workstation(w).ip}),
    Sample("sysmon_22", lambda w: sysmon(w, 22, {"QueryName": "outlook.office365.com", "QueryStatus": "0",
                                                     "QueryResults": f"::ffff:{EXCHANGE_ONLINE};"}),
           xml_find("sysmon", ws_name, "Microsoft-Windows-Sysmon/Operational", 122),
           lambda w: {"EventCode": "22", "query": "outlook.office365.com"}),
    Sample("sysmon_10", lambda w: sysmon_10(w), xml_find("sysmon", ws_name, "Microsoft-Windows-Sysmon/Operational", 110),
           lambda w: {"EventCode": "10", "TargetImage": LSASS, "GrantedAccess": "0x1010",
                      "SourceImage": r"C:\Users\Public\svc.exe", "user": owner(w).sam}),
    Sample("ps_4104", lambda w: render_powershell(NOW, w.host("MFG-SQL01"), RID + 41, "Get-Process | Sort-Object CPU",
                                                      "{6c5c9d2e-41e0-4c2b-9a13-7e6c2d4f8a01}"),
           xml_find("wineventlog", lambda w: "MFG-SQL01", "Microsoft-Windows-PowerShell/Operational", 41),
           lambda w: {"EventCode": "4104", "ScriptBlockText": "Get-Process | Sort-Object CPU", "dest": "MFG-SQL01"}),
    Sample("fw_traffic", traffic, lambda w: f'index=firewall sourcetype=fortigate_traffic host="MFG-FW01" sessionid={SID}',
           lambda w: {"src": workstation(w).ip, "dest": EXCHANGE_ONLINE, "src_port": "51544", "dest_port": "443",
                      "action": "allowed", "vendor_action": "close", "bytes_in": "38211", "bytes_out": "4410"}),
    Sample("fw_denied", denied, lambda w: f'index=firewall sourcetype=fortigate_traffic host="MFG-FW01" sessionid={SID + 1}',
           lambda w: {"src": ATTACKER, "dest": w.client("mfg").egress_ip, "dest_port": "3389", "action": "blocked",
                      "src_country": "Netherlands"}),
    Sample("fw_vpn", vpn_failure,
           lambda w: f'index=firewall sourcetype=fortigate_event host="MFG-FW01" eventtime={eventtime(vpn_failure(w))}',
           lambda w: {"user": owner(w).sam, "src": ATTACKER, "action": "failure"}),
    Sample("fw_webfilter", web_block, lambda w: f'index=firewall sourcetype=fortigate_utm sessionid={SID + 2}',
           lambda w: {"url": "https://invoice-share.example.net/doc", "category": "Malicious Websites",
                      "action": "blocked", "src": workstation(w).ip}),
    Sample("fw_ips", ips_drop, lambda w: f'index=firewall sourcetype=fortigate_utm sessionid={SID + 3}',
           lambda w: {"signature": "Apache.Log4j.Error.Log.Remote.Code.Execution", "action": "blocked",
                      "src": ATTACKER, "dest": w.host("MFG-APP01").ip, "dest_port": "443"}),
    Sample("signin", signin, lambda w: f'index=o365 sourcetype="azure:monitor:aad" "properties.id"="{SIGNIN_ID}"',
           lambda w: {"user": owner(w).upn, "src_ip": ATTACKER, "action": "failure", "app": "Office 365 Exchange Online",
                      "src_country": "NL"}),
    Sample("inbox_rule", inbox_rule, lambda w: f'index=o365 sourcetype="o365:management:activity" Id="{AUDIT_ID}"',
           lambda w: {"user": owner(w).upn, "src_ip": ATTACKER, "Operation": "New-InboxRule", "Workload": "Exchange"}),
]


@pytest.fixture(scope="module")
def sent(hec, search, world):
    """Send every sample once and wait until Splunk has indexed them all (a count that needs no extraction)."""
    since = int(time.time()) - 1
    events = [s.build(world) for s in SAMPLES]
    problems = {s.name: validate(e) for s, e in zip(SAMPLES, events) if validate(e)}
    assert not problems
    hec.send(events)
    spl = f"search index IN (wineventlog, sysmon, firewall, o365) _index_earliest={since} | stats count"
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        rows = search.export(spl, "-1d", "+1d")
        if rows and int(rows[0]["count"]) >= len(events):
            return
        time.sleep(2)
    pytest.fail("the samples were never indexed")


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_fields_extracted(sample, sent, search, world):
    expected = sample.expected(world)
    names = sorted(expected)
    rows = search.export(f"{sample.find(world)} | table {' '.join(names)} client", "-1d", "+1d")
    assert len(rows) == 1, f"{sample.name}: the find search returned {len(rows)} rows"
    assert {k: rows[0].get(k) for k in names} == expected
    assert rows[0]["client"] == sample.client
