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

# --- FortiGate (FortiOS 7.x syslog key=value lines) ---------------------------------------------

FORTIGATE_SOURCETYPES = {"traffic": "fortigate_traffic", "event": "fortigate_event", "utm": "fortigate_utm"}
FORTIGATE_HEADER = ("date", "time", "devname", "devid", "eventtime", "tz", "logid", "type", "subtype", "level", "vd")
# FortiOS writes these bare; every other value is a quoted string.
FORTIGATE_INT_FIELDS = frozenset({"eventtime", "srcport", "dstport", "sessionid", "proto", "policyid", "duration",
                                  "sentbyte", "rcvdbyte", "sentpkt", "rcvdpkt", "transport", "tunnelid", "attackid",
                                  "incidentserialno", "cat", "crscore", "craction", "appid", "tranport"})
FORTIGATE_IP_FIELDS = frozenset({"srcip", "dstip", "transip", "tranip", "remip", "tunnelip"})
FORTIGATE_BARE_FIELDS = FORTIGATE_IP_FIELDS | {"date", "time"}
FORTIGATE_COUNTRY_FIELDS = (("srcip", "srccountry"), ("dstip", "dstcountry"))

TRAFFIC_ACTIONS = frozenset({"accept", "close", "timeout", "deny", "server-rst", "client-rst"})
TRAFFIC_REQUIRED = ("srcip", "srcport", "srcintf", "dstip", "dstport", "dstintf", "srccountry", "dstcountry",
                    "sessionid", "proto", "action", "policyid", "service", "duration", "sentbyte", "rcvdbyte")
VPN_REQUIRED = ("logdesc", "action", "tunneltype", "remip", "user", "reason", "msg")
WEBFILTER_REQUIRED = ("eventtype", "srcip", "dstip", "srccountry", "dstcountry", "hostname", "url", "catdesc",
                      "action", "msg")
IPS_REQUIRED = ("eventtype", "srcip", "dstip", "dstport", "srccountry", "dstcountry", "attack", "severity", "action")


@dataclass(frozen=True)
class FortiLog:
    logid: str
    level: str
    required: tuple[str, ...]
    defaults: Mapping[str, str] = field(default_factory=dict)
    rules: Mapping[str, frozenset[str]] = field(default_factory=dict)


# Keyed by (type, subtype, action); action None covers every action the entry's rules allow.
FORTIGATE_LOGS: dict[tuple[str, str, str | None], FortiLog] = {
    ("traffic", "forward", None): FortiLog("0000000013", "notice", TRAFFIC_REQUIRED, rules={"action": TRAFFIC_ACTIONS}),
    ("traffic", "local", None): FortiLog("0001000014", "notice", TRAFFIC_REQUIRED, rules={"action": TRAFFIC_ACTIONS}),
    ("event", "vpn", "tunnel-up"): FortiLog("0101039947", "information", VPN_REQUIRED,
                                            {"logdesc": "SSL VPN tunnel up"}),
    ("event", "vpn", "tunnel-down"): FortiLog("0101039948", "information", VPN_REQUIRED,
                                              {"logdesc": "SSL VPN tunnel down"}),
    ("event", "vpn", "ssl-login-fail"): FortiLog("0101039426", "alert", VPN_REQUIRED, {"logdesc": "SSL VPN login fail"}),
    ("utm", "webfilter", "blocked"): FortiLog("0316013056", "warning", WEBFILTER_REQUIRED, {"eventtype": "ftgd_blk"}),
    ("utm", "webfilter", "passthrough"): FortiLog("0317013312", "notice", WEBFILTER_REQUIRED, {"eventtype": "ftgd_allow"}),
    ("utm", "ips", None): FortiLog("0419016384", "alert", IPS_REQUIRED, {"eventtype": "signature"},
                                   {"action": frozenset({"dropped", "detected", "reset"}),
                                    "severity": frozenset({"info", "low", "medium", "high", "critical"})}),
}


def fortigate_log(kind: str, subtype: str, action: str) -> FortiLog | None:
    return FORTIGATE_LOGS.get((kind, subtype, action)) or FORTIGATE_LOGS.get((kind, subtype, None))


# FortiGuard web filter categories (catdesc) and their numbers (cat).
FORTIGUARD_CATEGORIES: dict[str, int] = {
    "Hacking": 3, "Illegal or Unethical": 4, "Gambling": 11, "Advertising": 17, "Freeware and Software Downloads": 19,
    "Games": 20, "Web-based Email": 23, "File Sharing and Storage": 24, "Streaming Media and Download": 25,
    "Malicious Websites": 26, "Entertainment": 28, "Education": 30, "Finance and Banking": 31,
    "Health and Wellness": 33, "Job Search": 34, "News and Media": 36, "Social Networking": 37, "Reference": 39,
    "Search Engines and Portals": 41, "Shopping": 42, "Sports": 46, "Travel": 47, "Business": 49,
    "Information and Computer Security": 50, "Government and Legal Organizations": 51,
    "Information Technology": 52, "Web Hosting": 56, "Proxy Avoidance": 59, "Phishing": 61,
    "Instant Messaging": 69, "Peer-to-peer File Sharing": 72, "Secure Websites": 81, "Content Servers": 82,
    "Web-based Applications": 84, "Domain Parking": 85, "Spam URLs": 86, "Dynamic DNS": 88,
    "Newly Observed Domain": 90, "Newly Registered Domain": 91, "Remote Access": 93, "Online Meeting": 95,
    "URL Shortening": 97, "Crypto Mining": 98, "Potentially Unwanted Program": 99,
    "Artificial Intelligence Technology": 100,
}

# FortiGuard IPS signatures: attack name -> (attackid, severity, the group its log message names).
IPS_SIGNATURES: dict[str, tuple[int, str, str]] = {
    "Apache.Log4j.Error.Log.Remote.Code.Execution": (51006, "critical", "applications3"),
    "MS.Exchange.Server.Autodiscover.Remote.Code.Execution": (50825, "critical", "web_app3"),
    "Fortinet.FortiOS.SSL.VPN.Web.Portal.Pathname.Information.Disclosure": (47998, "critical", "web_app3"),
    "MS.SMB.Server.SMB1.Trans2.Secondary.Handling.Code.Execution": (43796, "critical", "server"),
    "Bash.Function.Definitions.Remote.Code.Execution": (39294, "critical", "web_app3"),
    "HTTP.URI.SQL.Injection": (15621, "high", "web_app3"),
    "Nmap.Script.Scanner": (19811, "low", "scanner"),
    "ZGrab.Scanner": (48394, "info", "scanner"),
}


# --- Entra ID sign-ins (Azure Monitor diagnostic settings, as the Event Hub input delivers them) -----

SIGNIN_CATEGORIES = {True: "SignInLogs", False: "NonInteractiveUserSignInLogs"}
SIGNIN_PROPERTIES = ("id", "correlationId", "userPrincipalName", "userDisplayName", "userId", "ipAddress", "location",
                     "status", "appDisplayName", "clientAppUsed", "conditionalAccessStatus", "isInteractive",
                     "userAgent", "authenticationDetails")
CA_STATUSES = frozenset({"success", "failure", "notApplied"})
CLIENT_APPS = frozenset({"Browser", "Mobile Apps and Desktop clients", "Exchange ActiveSync", "IMAP4", "POP3",
                         "Authenticated SMTP", "Exchange Web Services", "MAPI Over HTTP", "Other clients"})
# Microsoft's sign-in error codes and the failure reasons Entra records for them.
ENTRA_ERRORS: dict[int, str] = {
    0: "",
    50053: "The account is locked, you've tried to sign in too many times with an incorrect user ID or password.",
    50055: "The password is expired.",
    50057: "The user account is disabled.",
    50074: "Strong Authentication is required.",
    50076: "Due to a configuration change made by your administrator, or because you moved to a new location, you "
           "must use multi-factor authentication to access the resource.",
    50126: "Error validating credentials due to invalid username or password.",
    50140: "This error occurred due to 'Keep me signed in' interrupt when the user was signing in.",
    50173: "The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have "
           "changed or reset their password.",
    53003: "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.",
    500121: "Authentication failed during strong authentication request.",
}
PASSWORD_REJECTED = frozenset({50053, 50055, 50057, 50126})
TOKEN_REJECTED = frozenset({50173})  # an app's saved token no longer counts; Entra checks no password
APP_IDS: dict[str, str] = {
    "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
    "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000",
    "Microsoft Teams": "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
    "Microsoft Office": "d3590ed6-52b3-4102-aeff-aad2292ab01c",
    "OfficeHome": "4765445b-32c6-49b0-83e6-1d93765276ca",
    "One Outlook Web": "9199bf20-a13f-4107-85dc-02114787ef48",
    "OneDrive SyncEngine": "ab9b8c07-8f02-4f72-87fa-80105867a763",
    "Microsoft Authentication Broker": "29d9ed98-a469-4536-ade2-f981bc1d605e",
    "Windows Sign In": "38aa3b87-a06d-4817-b275-7a316988d93b",
    "Azure Portal": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
    "Microsoft Azure PowerShell": "1950a258-227b-4e31-a9cf-717495945fc2",
}

# --- Microsoft 365 unified audit log (Office 365 Management Activity API) -----------------------

AUDIT_REQUIRED = ("CreationTime", "Id", "Operation", "OrganizationId", "RecordType", "ResultStatus", "UserKey",
                  "UserType", "Workload", "ClientIP", "UserId")
EXCHANGE = frozenset({"Exchange"})
FILES = frozenset({"SharePoint", "OneDrive"})
DIRECTORY = frozenset({"AzureActiveDirectory"})


@dataclass(frozen=True)
class AuditOperation:
    record_type: int
    workloads: frozenset[str]
    result_status: str


# RecordType values: 1 ExchangeAdmin, 2 ExchangeItem, 6 SharePointFileOperation, 8 AzureActiveDirectory,
# 15 AzureActiveDirectoryStsLogon, 50 ExchangeItemAggregated.
AUDIT_OPERATIONS: dict[str, AuditOperation] = {
    "UserLoggedIn": AuditOperation(15, DIRECTORY, "Success"),
    "UserLoginFailed": AuditOperation(15, DIRECTORY, "Failed"),
    "FileAccessed": AuditOperation(6, FILES, "Succeeded"),
    "FileModified": AuditOperation(6, FILES, "Succeeded"),
    "FileDownloaded": AuditOperation(6, FILES, "Succeeded"),
    "FileUploaded": AuditOperation(6, FILES, "Succeeded"),
    "New-InboxRule": AuditOperation(1, EXCHANGE, "True"),
    "Set-InboxRule": AuditOperation(1, EXCHANGE, "True"),
    "Set-Mailbox": AuditOperation(1, EXCHANGE, "True"),
    "UpdateInboxRules": AuditOperation(2, EXCHANGE, "Succeeded"),
    "Send": AuditOperation(2, EXCHANGE, "Succeeded"),
    "MailItemsAccessed": AuditOperation(50, EXCHANGE, "Succeeded"),
    "Add member to role.": AuditOperation(8, DIRECTORY, "Success"),
    "Add user.": AuditOperation(8, DIRECTORY, "Success"),
    "Disable account.": AuditOperation(8, DIRECTORY, "Success"),
    "Reset user password.": AuditOperation(8, DIRECTORY, "Success"),
}
