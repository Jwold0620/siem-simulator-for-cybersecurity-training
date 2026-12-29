import re

import pytest

from siemsim.formats.validate import parse_fields, validate
from siemsim.formats.winxml import render_powershell, render_security, render_sysmon

SID = "S-1-5-21-3623811015-3361044348-30300820-1013"


def network_logon(**changes):
    data = {
        "SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0",
        "TargetUserSid": SID, "TargetUserName": "jdoe", "TargetDomainName": "IRONVALE", "TargetLogonId": "0x3e1f9a2",
        "LogonType": "3", "LogonProcessName": "Kerberos", "AuthenticationPackageName": "Kerberos",
        "WorkstationName": "-", "IpAddress": "10.40.10.23", "IpPort": "51544",
    }
    data.update(changes)
    return data


@pytest.fixture
def fs01(world):
    return world.host("MFG-FS01")


def test_security_4624_valid_and_parses(fs01, T):
    event = render_security(T, fs01, 4624, 7, network_logon())
    assert validate(event) == []
    fields = parse_fields(event)
    assert (fields["EventID"], fields["Computer"], fields["TargetUserName"]) == ("4624", "MFG-FS01.corp.ironvale.com", "jdoe")
    assert (fields["Channel"], fields["EventRecordID"], fields["Provider"]) == ("Security", "7", "Microsoft-Windows-Security-Auditing")
    assert re.fullmatch(r"2026-12-09T16:30:00\.\d{7}Z", fields["SystemTime"])
    assert fields["Keywords"] == "0x8020000000000000"
    assert (event.index, event.source, event.sourcetype) == ("wineventlog", "XmlWinEventLog:Security", "XmlWinEventLog")
    assert (event.host, event.client, event.time) == ("MFG-FS01", "mfg", T)


def test_validate_flags_missing_required_field(fs01, T):
    data = network_logon()
    del data["LogonType"]
    errors = validate(render_security(T, fs01, 4624, 8, data))
    assert errors and any("LogonType" in e for e in errors)


def test_validate_flags_bad_logon_type(fs01, T):
    assert validate(render_security(T, fs01, 4624, 9, network_logon(LogonType="6")))


def test_validate_flags_unexpected_field(fs01, T):
    errors = validate(render_security(T, fs01, 4624, 9, network_logon(LogonTyp="3")))
    assert any("LogonTyp" in e for e in errors)


def test_validate_rejects_unsupported_event_id(fs01, T):
    assert validate(render_security(T, fs01, 4663, 10, {"SubjectUserName": "jdoe"}))


def test_failed_logon_is_an_audit_failure_with_known_status(fs01, T):
    data = network_logon(Status="0xC000006D", SubStatus="0xC000006A", FailureReason="%%2313")
    for name in ("TargetLogonId",):
        del data[name]
    event = render_security(T, fs01, 4625, 11, data)
    assert validate(event) == []
    assert parse_fields(event)["Keywords"] == "0x8010000000000000"
    locked = dict(data, Status="0xC0000234", SubStatus="0x0", FailureReason="%%2307")
    assert validate(render_security(T, fs01, 4625, 12, locked)) == []
    assert validate(render_security(T, fs01, 4625, 13, dict(data, Status="0xC0000999")))


def test_values_are_escaped_and_round_trip(fs01, T):
    command = """cmd.exe /c echo "a&b" <in.txt >'out.txt'"""
    data = {
        "SubjectUserSid": SID, "SubjectUserName": "jdoe", "SubjectDomainName": "IRONVALE", "SubjectLogonId": "0x3e1f9a2",
        "NewProcessId": "0x1a2c", "NewProcessName": r"C:\Windows\System32\cmd.exe", "TokenElevationType": "%%1938",
        "ProcessId": "0x10b4", "CommandLine": command, "ParentProcessName": r"C:\Windows\explorer.exe",
        "MandatoryLabel": "S-1-16-8192",
    }
    event = render_security(T, fs01, 4688, 14, data)
    assert validate(event) == []
    assert parse_fields(event)["CommandLine"] == command


def test_security_log_cleared_uses_eventlog_provider(fs01, T):
    data = {"SubjectUserSid": SID, "SubjectUserName": "jdoe", "SubjectDomainName": "IRONVALE", "SubjectLogonId": "0x3e1f9a2"}
    event = render_security(T, fs01, 1102, 15, data)
    assert validate(event) == []
    fields = parse_fields(event)
    assert (fields["Provider"], fields["EventID"], fields["SubjectUserName"]) == ("Microsoft-Windows-Eventlog", "1102", "jdoe")


def test_sysmon_1_valid(world, T):
    host = world.host("MFG-DC01")
    data = {
        "ProcessGuid": "{5ce6d1a1-2f3a-6767-a1b2-000000001f00}", "ProcessId": "6880",
        "Image": r"C:\Windows\System32\whoami.exe", "FileVersion": "10.0.20348.1 (WinBuild.160101.0800)",
        "Description": "whoami - displays logged on user information", "Product": "Microsoft® Windows® Operating System",
        "Company": "Microsoft Corporation", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all",
        "CurrentDirectory": "C:\\Users\\jdoe\\", "User": r"IRONVALE\jdoe", "LogonGuid": "{5ce6d1a1-1111-6767-9a2f-3e0300000000}",
        "LogonId": "0x3e1f9a2", "TerminalSessionId": "1", "IntegrityLevel": "Medium",
        "Hashes": "SHA256=A1B2C3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDEEFF00",
        "ParentProcessGuid": "{5ce6d1a1-2e11-6767-9f00-000000001f00}", "ParentProcessId": "4412",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "ParentCommandLine": '"C:\\Windows\\system32\\cmd.exe"',
        "ParentUser": r"IRONVALE\jdoe",
    }
    event = render_sysmon(T, host, 1, 21, data)
    assert validate(event) == []
    fields = parse_fields(event)
    assert (fields["Provider"], fields["Channel"]) == ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
    assert fields["UtcTime"] == "2026-12-09 16:30:00.000"
    assert (event.index, event.source) == ("sysmon", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")


def test_powershell_4104_valid(world, T):
    host = world.host("MFG-SQL01")
    event = render_powershell(T, host, 3, "Get-Process | Sort-Object CPU -Descending", "{6c5c9d2e-7a51-4c4d-9e5e-2c1d0f3b8a77}")
    assert validate(event) == []
    fields = parse_fields(event)
    assert fields["ScriptBlockText"] == "Get-Process | Sort-Object CPU -Descending"
    assert (fields["MessageNumber"], fields["MessageTotal"], fields["Path"]) == ("1", "1", "")
    assert (event.index, event.source) == ("wineventlog", "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational")
    assert validate(render_powershell(T, host, 4, "x", "{6c5c9d2e-7a51-4c4d-9e5e-2c1d0f3b8a77}", message_number=3, message_total=2))


def test_validate_flags_event_routed_to_wrong_index(fs01, T):
    from dataclasses import replace

    event = render_security(T, fs01, 4624, 16, network_logon())
    assert validate(replace(event, index="sysmon"))
    assert validate(replace(event, source="XmlWinEventLog:System"))


def test_credential_validation_keywords_follow_status(world, T):
    dc = world.host("MFG-DC01")
    ok = render_security(T, dc, 4776, 17, {"TargetUserName": "jdoe", "Workstation": "MFG-WS0001", "Status": "0x0"})
    bad = render_security(T, dc, 4776, 18, {"TargetUserName": "jdoe", "Workstation": "MFG-WS0001", "Status": "0xc000006a"})
    assert validate(ok) == [] and validate(bad) == []
    assert (parse_fields(ok)["Keywords"], parse_fields(bad)["Keywords"]) == ("0x8020000000000000", "0x8010000000000000")


def test_validate_flags_malformed_guids(fs01, T):
    long_tail = network_logon(LogonGuid="{5ce6d1a1-1111-6767-9a2f-3e03000000000000}")
    assert validate(render_security(T, fs01, 4624, 8, long_tail)) == ["LogonGuid is not a braced GUID"]
    unbraced = network_logon(LogonGuid="5ce6d1a1-1111-6767-9a2f-3e0300000000")
    assert validate(render_security(T, fs01, 4624, 9, unbraced)) == ["LogonGuid is not a braced GUID"]
    created = render_sysmon(T, fs01, 11, 5, {"ProcessGuid": "{5ce6d1a1-2f3a-6767-a1b2}", "ProcessId": "6880",
                                             "Image": r"C:\Users\Public\svc.exe", "TargetFilename": r"C:\out.dmp",
                                             "User": r"IRONVALE\jdoe"})
    assert validate(created) == ["ProcessGuid is not a braced GUID"]
