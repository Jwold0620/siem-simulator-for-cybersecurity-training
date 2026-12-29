"""What each supported Windows event looks like: header values, Data fields in order, defaults, value rules.

Field lists and header values follow Microsoft's event documentation ("Advanced security audit
policy" event pages, Sysmon's schema, PowerShell script block logging) and public samples.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"

AUDITING = ("Microsoft-Windows-Security-Auditing", "{54849625-5478-4994-a5ba-3e3b0328c30d}")
EVENTLOG = ("Microsoft-Windows-Eventlog", "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}")
SYSMON_PROVIDER = ("Microsoft-Windows-Sysmon", "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}")
POWERSHELL_PROVIDER = ("Microsoft-Windows-PowerShell", "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}")

AUDIT_SUCCESS = "0x8020000000000000"
AUDIT_FAILURE = "0x8010000000000000"
NULL_GUID = "{00000000-0000-0000-0000-000000000000}"

LOGON_TYPES = frozenset({"2", "3", "4", "5", "7", "8", "9", "10", "11"})
# NTSTATUS codes for failed logons. 0xC000006E is the Status that goes with the account
# restriction SubStatus codes (disabled, outside hours, workstation, expired account), and a
# lockout reports SubStatus 0x0.
LOGON_FAILURE_STATUS = frozenset({"0xc000006d", "0xc000006a", "0xc0000064", "0xc0000234", "0xc0000072",
                                  "0xc000006f", "0xc0000070", "0xc0000071", "0xc0000193", "0xc000006e"})
LOGON_FAILURE_SUBSTATUS = LOGON_FAILURE_STATUS | {"0x0"}
NTLM_STATUS = LOGON_FAILURE_STATUS | {"0x0", "0xc0000224"}
KERBEROS_STATUS = frozenset({"0x0", "0x6", "0x12", "0x17", "0x18", "0x25"})
PREAUTH_FAILURE_STATUS = frozenset({"0x10", "0x12", "0x17", "0x18", "0x25"})

SUBJECT = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")
ACCOUNT_CHANGE = ("TargetUserName", "TargetDomainName", "TargetSid", *SUBJECT)
GROUP_CHANGE = ("MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", *SUBJECT, "PrivilegeList")


@dataclass(frozen=True)
class Schema:
    channel: str
    provider: tuple[str, str]
    version: int
    level: int
    task: int
    opcode: int
    keywords: str
    fields: tuple[str, ...]
    defaults: Mapping[str, str] = field(default_factory=dict)
    rules: Mapping[str, frozenset[str]] = field(default_factory=dict)
    keywords_follow_status: bool = False
    user_data: str | None = None


def _security(task: int, fields: tuple[str, ...], *, version: int = 0, keywords: str = AUDIT_SUCCESS,
              defaults: Mapping[str, str] | None = None, rules: Mapping[str, frozenset[str]] | None = None,
              follow_status: bool = False) -> Schema:
    return Schema(SECURITY, AUDITING, version, 0, task, 0, keywords, fields, defaults or {}, rules or {},
                  follow_status)


def _sysmon(event_id: int, version: int, fields: tuple[str, ...], defaults: Mapping[str, str] | None = None,
            rules: Mapping[str, frozenset[str]] | None = None) -> Schema:
    return Schema(SYSMON, SYSMON_PROVIDER, version, 4, event_id, 0, "0x8000000000000000", ("RuleName", *fields),
                  {"RuleName": "-", **(defaults or {})}, rules or {})


SECURITY_SCHEMAS: dict[int, Schema] = {
    4624: _security(12544, (*SUBJECT, "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId",
                            "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName",
                            "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
                            "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode",
                            "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount",
                            "TargetLinkedLogonId", "ElevatedToken"),
                    version=2,
                    defaults={"LogonGuid": NULL_GUID, "TransmittedServices": "-", "LmPackageName": "-",
                              "KeyLength": "0", "ProcessId": "0x0", "ProcessName": "-", "ImpersonationLevel": "%%1833",
                              "RestrictedAdminMode": "-", "TargetOutboundUserName": "-",
                              "TargetOutboundDomainName": "-", "VirtualAccount": "%%1843",
                              "TargetLinkedLogonId": "0x0", "ElevatedToken": "%%1843"},
                    rules={"LogonType": LOGON_TYPES}),
    4625: _security(12544, (*SUBJECT, "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason",
                            "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName",
                            "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
                            "ProcessName", "IpAddress", "IpPort"),
                    keywords=AUDIT_FAILURE,
                    defaults={"TransmittedServices": "-", "LmPackageName": "-", "KeyLength": "0",
                              "ProcessId": "0x0", "ProcessName": "-"},
                    rules={"LogonType": LOGON_TYPES, "Status": LOGON_FAILURE_STATUS,
                           "SubStatus": LOGON_FAILURE_SUBSTATUS}),
    4634: _security(12545, ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
                    rules={"LogonType": LOGON_TYPES}),
    4647: _security(12545, ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId")),
    4648: _security(12544, (*SUBJECT, "LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid",
                            "TargetServerName", "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort"),
                    defaults={"LogonGuid": NULL_GUID, "TargetLogonGuid": NULL_GUID}),
    4672: _security(12548, (*SUBJECT, "PrivilegeList")),
    4688: _security(13312, (*SUBJECT, "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId",
                            "CommandLine", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId",
                            "ParentProcessName", "MandatoryLabel"),
                    version=2,
                    defaults={"TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-",
                              "TargetLogonId": "0x0"},
                    rules={"TokenElevationType": frozenset({"%%1936", "%%1937", "%%1938"})}),
    4697: _security(12289, (*SUBJECT, "ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType",
                            "ServiceAccount")),
    4698: _security(12804, (*SUBJECT, "TaskName", "TaskContent")),
    4720: _security(13824, (*ACCOUNT_CHANGE, "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName",
                            "HomeDirectory", "HomePath", "ScriptPath", "ProfilePath", "UserWorkstations",
                            "PasswordLastSet", "AccountExpires", "PrimaryGroupId", "AllowedToDelegateTo",
                            "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters", "SidHistory",
                            "LogonHours"),
                    defaults={"PrivilegeList": "-", "HomeDirectory": "-", "HomePath": "-", "ScriptPath": "-",
                              "ProfilePath": "-", "UserWorkstations": "-", "PasswordLastSet": "%%1794",
                              "AccountExpires": "%%1794", "PrimaryGroupId": "513", "AllowedToDelegateTo": "-",
                              "OldUacValue": "0x0", "NewUacValue": "0x15",
                              "UserAccountControl": "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084",
                              "UserParameters": "%%1793", "SidHistory": "-", "LogonHours": "%%1797"}),
    4722: _security(13824, ACCOUNT_CHANGE),
    4724: _security(13824, ACCOUNT_CHANGE),
    4725: _security(13824, ACCOUNT_CHANGE),
    4740: _security(13824, ACCOUNT_CHANGE),
    4728: _security(13826, GROUP_CHANGE, defaults={"PrivilegeList": "-"}),
    4732: _security(13826, GROUP_CHANGE, defaults={"PrivilegeList": "-"}),
    4756: _security(13826, GROUP_CHANGE, defaults={"PrivilegeList": "-"}),
    4768: _security(14339, ("TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid",
                            "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort",
                            "CertIssuerName", "CertSerialNumber", "CertThumbprint"),
                    defaults={"CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""},
                    rules={"Status": KERBEROS_STATUS}, follow_status=True),
    4769: _security(14337, ("TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions",
                            "TicketEncryptionType", "IpAddress", "IpPort", "Status", "LogonGuid",
                            "TransmittedServices"),
                    defaults={"LogonGuid": NULL_GUID, "TransmittedServices": "-"},
                    rules={"Status": KERBEROS_STATUS}, follow_status=True),
    4771: _security(14339, ("TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType",
                            "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"),
                    keywords=AUDIT_FAILURE,
                    defaults={"CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""},
                    rules={"Status": PREAUTH_FAILURE_STATUS}),
    4776: _security(14336, ("PackageName", "TargetUserName", "Workstation", "Status"),
                    defaults={"PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"},
                    rules={"Status": NTLM_STATUS}, follow_status=True),
    1102: Schema(SECURITY, EVENTLOG, 0, 4, 104, 0, "0x4020000000000000", SUBJECT, user_data="LogFileCleared"),
}

SYSMON_SCHEMAS: dict[int, Schema] = {
    1: _sysmon(1, 5, ("UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description", "Product",
                      "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid",
                      "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes", "ParentProcessGuid",
                      "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser")),
    3: _sysmon(3, 5, ("UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated",
                      "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName",
                      "DestinationIsIpv6", "DestinationIp", "DestinationHostname", "DestinationPort",
                      "DestinationPortName"),
               defaults={"SourceIsIpv6": "false", "SourceHostname": "-", "SourcePortName": "-",
                         "DestinationIsIpv6": "false", "DestinationHostname": "-", "DestinationPortName": "-"},
               rules={"Protocol": frozenset({"tcp", "udp"}), "Initiated": frozenset({"true", "false"})}),
    10: _sysmon(10, 3, ("UtcTime", "SourceProcessGUID", "SourceProcessId", "SourceThreadId", "SourceImage",
                        "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess", "CallTrace",
                        "SourceUser", "TargetUser")),
    11: _sysmon(11, 2, ("UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "User")),
    13: _sysmon(13, 2, ("EventType", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetObject", "Details", "User"),
                defaults={"EventType": "SetValue"}, rules={"EventType": frozenset({"setvalue"})}),
    22: _sysmon(22, 5, ("UtcTime", "ProcessGuid", "ProcessId", "QueryName", "QueryStatus", "QueryResults", "Image",
                        "User"),
                defaults={"QueryStatus": "0"}),
}

POWERSHELL_SCHEMAS: dict[int, Schema] = {
    4104: Schema(POWERSHELL, POWERSHELL_PROVIDER, 1, 5, 2, 15, "0x0",
                 ("MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path")),
}

SCHEMAS: dict[tuple[str, int], Schema] = {
    **{(SECURITY, i): s for i, s in SECURITY_SCHEMAS.items()},
    **{(SYSMON, i): s for i, s in SYSMON_SCHEMAS.items()},
    **{(POWERSHELL, i): s for i, s in POWERSHELL_SCHEMAS.items()},
}
INDEX_FOR_CHANNEL = {SECURITY: "wineventlog", SYSMON: "sysmon", POWERSHELL: "wineventlog"}
