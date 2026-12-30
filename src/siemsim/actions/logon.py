"""Logons and logoffs, with the domain controller events that go with them."""
from __future__ import annotations

import ipaddress
from datetime import datetime

from siemsim.actions.context import (ADMIN_ROLES, NULL_SID, SYSTEM_LOGON_ID, SYSTEM_SID, ActionContext, group,
                                     stable_guid)
from siemsim.formats.event import EventGroup
from siemsim.formats.schemas import NULL_GUID, SECURITY
from siemsim.formats.winxml import render_security
from siemsim.world.model import Host, Person

WINLOGON = r"C:\Windows\System32\winlogon.exe"
INTERACTIVE_TYPES = frozenset({"2", "7", "11"})
ADMIN_PRIVILEGES = "\n\t\t\t".join((
    "SeSecurityPrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeDebugPrivilege", "SeSystemEnvironmentPrivilege", "SeImpersonatePrivilege",
    "SeDelegateSessionUserImpersonatePrivilege"))
# FailureReason for each NTSTATUS (SubStatus when it has one).
FAILURE_REASONS = {"0xc0000064": "%%2313", "0xc000006a": "%%2313", "0xc0000234": "%%2307", "0xc0000072": "%%2310",
                   "0xc000006f": "%%2311", "0xc0000070": "%%2312", "0xc0000071": "%%2309", "0xc0000193": "%%2305"}
# A failed console logon fails at Kerberos: (event, Kerberos status) for each NTSTATUS.
KERBEROS_FAILURES = {"0xc000006a": (4771, "0x18"), "0xc0000064": (4768, "0x6"), "0xc0000234": (4768, "0x12"),
                     "0xc0000072": (4768, "0x12"), "0xc0000193": (4768, "0x12"), "0xc0000071": (4768, "0x17")}

Plan = list[tuple[Host, int, dict[str, str]]]


def emit(ctx: ActionContext, at: datetime, plan: Plan) -> EventGroup:
    """Render a planned sequence of Security events, in order, within two seconds of `at`."""
    return group([render_security(t, host, event_id, ctx.record(host, SECURITY), data)
                  for t, (host, event_id, data) in zip(ctx.times(at, len(plan)), plan)])


def machine_subject(ctx: ActionContext, host: Host) -> dict[str, str]:
    return {"SubjectUserSid": SYSTEM_SID, "SubjectUserName": f"{host.name}$",
            "SubjectDomainName": ctx.machine_domain(host), "SubjectLogonId": SYSTEM_LOGON_ID}


def account_subject(sid: str, account: str, domain: str, logon_id: str) -> dict[str, str]:
    return {"SubjectUserSid": sid, "SubjectUserName": account, "SubjectDomainName": domain, "SubjectLogonId": logon_id}


NULL_SUBJECT = {"SubjectUserSid": NULL_SID, "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0"}


def _is_domain_account(ctx: ActionContext, host: Host, domain: str) -> bool:
    ad = ctx.client_of(host).ad_domain
    return ad is not None and domain.upper() == ad.upper()


def _source_name(ctx: ActionContext, src_ip: str | None) -> str:
    source = ctx.world.host_by_ip(src_ip) if src_ip else None
    return source.name if source else "-"


def _session_id(ctx: ActionContext) -> str:
    return hex(0x100000 + ctx.rng.getrandbits(28))


def _privileges(sid: str, account: str, domain: str, logon_id: str) -> dict[str, str]:
    return {**account_subject(sid, account, domain, logon_id), "PrivilegeList": ADMIN_PRIVILEGES}


def interactive_logon(ctx: ActionContext, person: Person, host: Host, at: datetime) -> EventGroup:
    """A person signs in at a console: Kerberos at a DC for domain users, then 4624 type 2 on the machine."""
    client = ctx.world.client(person.client)
    name, domain, sid = ctx.windows_name(person), ctx.windows_domain(person), ctx.sid(person)
    logon_id = ctx.logon_id(host, name, ctx.local_day(at))
    admin = person.role in ADMIN_ROLES
    plan: Plan = []
    ticket_guid = NULL_GUID
    dc = ctx.dc(client)
    if dc is not None:
        realm = ctx.realm(client)
        ticket_guid = "{" + stable_guid(ctx.world.seed, "ticket", host.name, name, at.isoformat()) + "}"
        plan.append((dc, 4768, {
            "TargetUserName": name, "TargetDomainName": realm, "TargetSid": sid, "ServiceName": "krbtgt",
            "ServiceSid": f"{ctx.domain_sid(client)}-502", "TicketOptions": "0x40810010", "Status": "0x0",
            "TicketEncryptionType": "0x12", "PreAuthType": "2", "IpAddress": f"::ffff:{host.ip}", "IpPort": ctx.port()}))
        plan.append((dc, 4769, {
            "TargetUserName": f"{name}@{realm}", "TargetDomainName": realm, "ServiceName": f"{host.name}$",
            "ServiceSid": ctx.computer_sid(host), "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12",
            "IpAddress": f"::ffff:{host.ip}", "IpPort": ctx.port(), "Status": "0x0", "LogonGuid": ticket_guid}))
    if host.logs_endpoint:
        plan.append((host, 4624, {
            **machine_subject(ctx, host), "TargetUserSid": sid, "TargetUserName": name, "TargetDomainName": domain,
            "TargetLogonId": logon_id, "LogonType": "2", "LogonProcessName": "User32 ",
            "AuthenticationPackageName": "Negotiate", "WorkstationName": host.name, "LogonGuid": ticket_guid,
            "ProcessId": hex(ctx.procs.service(host, WINLOGON).pid), "ProcessName": WINLOGON, "IpAddress": "127.0.0.1",
            "IpPort": "0", "ElevatedToken": "%%1842" if admin else "%%1843"}))
        if admin:
            plan.append((host, 4672, _privileges(sid, name, domain, logon_id)))
    return emit(ctx, at, plan)


def logoff(ctx: ActionContext, person: Person, host: Host, at: datetime) -> EventGroup:
    """The person signs out: 4647, then the session's 4634."""
    if not host.logs_endpoint:
        return EventGroup(())
    name, domain, sid = ctx.windows_name(person), ctx.windows_domain(person), ctx.sid(person)
    target = {"TargetUserSid": sid, "TargetUserName": name, "TargetDomainName": domain,
              "TargetLogonId": ctx.logon_id(host, name, ctx.local_day(at))}
    return emit(ctx, at, [(host, 4647, target), (host, 4634, {**target, "LogonType": "2"})])


def network_logon(ctx: ActionContext, account: str, domain: str, target: Host, at: datetime, src_ip: str,
                  src_host: str | None, auth: str) -> EventGroup:
    """An account connects over the network (a file share, a remote admin tool): auth, 4624 type 3, 4634."""
    kerberos = auth.lower() == "kerberos"
    client = ctx.client_of(target)
    sid = ctx.account_sid(target, account, domain)
    logon_id = _session_id(ctx)
    ticket_guid = NULL_GUID
    plan: Plan = []
    if _is_domain_account(ctx, target, domain):
        dc = ctx.dc(client)
        assert dc is not None
        if kerberos:
            realm = ctx.realm(client)
            ticket_guid = "{" + stable_guid(ctx.world.seed, "ticket", target.name, account, at.isoformat()) + "}"
            plan.append((dc, 4769, {
                "TargetUserName": f"{account}@{realm}", "TargetDomainName": realm, "ServiceName": f"{target.name}$",
                "ServiceSid": ctx.computer_sid(target), "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12",
                "IpAddress": f"::ffff:{src_ip}", "IpPort": ctx.port(), "Status": "0x0", "LogonGuid": ticket_guid}))
        else:
            plan.append((dc, 4776, {"TargetUserName": account, "Workstation": src_host or "-", "Status": "0x0"}))
    elif kerberos:
        raise ValueError(f"{domain}\\{account} is a local account; local accounts authenticate with NTLM")
    elif target.logs_endpoint:
        plan.append((target, 4776, {"TargetUserName": account, "Workstation": src_host or "-", "Status": "0x0"}))
    if target.logs_endpoint:
        admin = ctx.is_admin(client, account)
        plan.append((target, 4624, {
            **NULL_SUBJECT, "TargetUserSid": sid, "TargetUserName": account, "TargetDomainName": domain,
            "TargetLogonId": logon_id, "LogonType": "3", "LogonProcessName": "Kerberos" if kerberos else "NtLmSsp ",
            "AuthenticationPackageName": "Kerberos" if kerberos else "NTLM",
            "WorkstationName": "-" if kerberos else src_host or "-", "LogonGuid": ticket_guid,
            "LmPackageName": "-" if kerberos else "NTLM V2", "KeyLength": "0" if kerberos else "128",
            "IpAddress": src_ip, "IpPort": ctx.port(), "ElevatedToken": "%%1842" if admin else "%%1843"}))
        if admin:
            plan.append((target, 4672, _privileges(sid, account, domain, logon_id)))
        plan.append((target, 4634, {"TargetUserSid": sid, "TargetUserName": account, "TargetDomainName": domain,
                                     "TargetLogonId": logon_id, "LogonType": "3"}))
    return emit(ctx, at, plan)


def rdp_logon(ctx: ActionContext, account: str, domain: str, target: Host, at: datetime, src_ip: str) -> EventGroup:
    """Remote Desktop with Network Level Authentication: an NTLM or Kerberos network logon, then type 10."""
    client = ctx.client_of(target)
    sid = ctx.account_sid(target, account, domain)
    from_internet = ipaddress.ip_address(src_ip).is_global
    domain_account = _is_domain_account(ctx, target, domain)
    kerberos = domain_account and not from_internet
    src_name = _source_name(ctx, src_ip)
    plan: Plan = []
    if domain_account:
        dc = ctx.dc(client)
        assert dc is not None
        if kerberos:
            realm = ctx.realm(client)
            plan.append((dc, 4769, {
                "TargetUserName": f"{account}@{realm}", "TargetDomainName": realm, "ServiceName": f"{target.name}$",
                "ServiceSid": ctx.computer_sid(target), "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12",
                "IpAddress": f"::ffff:{src_ip}", "IpPort": ctx.port(), "Status": "0x0"}))
        else:
            plan.append((dc, 4776, {"TargetUserName": account, "Workstation": src_name, "Status": "0x0"}))
    elif target.logs_endpoint:
        plan.append((target, 4776, {"TargetUserName": account, "Workstation": src_name, "Status": "0x0"}))
    if target.logs_endpoint:
        admin = ctx.is_admin(client, account)
        nla_id = _session_id(ctx)
        session = ctx.logon_id(target, account, ctx.local_day(at))
        target_account = {"TargetUserSid": sid, "TargetUserName": account, "TargetDomainName": domain}
        plan.append((target, 4624, {
            **NULL_SUBJECT, **target_account, "TargetLogonId": nla_id, "LogonType": "3",
            "LogonProcessName": "Kerberos" if kerberos else "NtLmSsp ",
            "AuthenticationPackageName": "Kerberos" if kerberos else "NTLM",
            "WorkstationName": "-" if kerberos else src_name, "LmPackageName": "-" if kerberos else "NTLM V2",
            "KeyLength": "0" if kerberos else "128", "IpAddress": src_ip, "IpPort": "0"}))
        plan.append((target, 4634, {**target_account, "TargetLogonId": nla_id, "LogonType": "3"}))
        plan.append((target, 4624, {
            **machine_subject(ctx, target), **target_account, "TargetLogonId": session, "LogonType": "10",
            "LogonProcessName": "User32 ", "AuthenticationPackageName": "Negotiate", "WorkstationName": target.name,
            "ProcessId": hex(ctx.procs.service(target, WINLOGON).pid), "ProcessName": WINLOGON, "IpAddress": src_ip,
            "IpPort": "0", "ElevatedToken": "%%1842" if admin else "%%1843"}))
        if admin:
            plan.append((target, 4672, _privileges(sid, account, domain, session)))
    return emit(ctx, at, plan)


def rdp_logoff(ctx: ActionContext, account: str, domain: str, host: Host, at: datetime) -> EventGroup:
    """The Remote Desktop user signs out: 4647, then the type 10 session's 4634 (sessions don't span midnight)."""
    if not host.logs_endpoint:
        return EventGroup(())
    target = {"TargetUserSid": ctx.account_sid(host, account, domain), "TargetUserName": account,
              "TargetDomainName": domain, "TargetLogonId": ctx.logon_id(host, account, ctx.local_day(at))}
    return emit(ctx, at, [(host, 4647, target), (host, 4634, {**target, "LogonType": "10"})])


def failed_logon(ctx: ActionContext, account: str, domain: str, host: Host, at: datetime, src_ip: str | None,
                 logon_type: int | str, status: str, sub_status: str) -> EventGroup:
    """A logon that fails: the DC's Kerberos or NTLM failure for domain accounts, then 4625 on the host."""
    logon_type, status, sub_status = str(logon_type), status.lower(), sub_status.lower()
    client = ctx.client_of(host)
    code = sub_status if sub_status != "0x0" else status
    console = logon_type in INTERACTIVE_TYPES
    src_name = _source_name(ctx, src_ip)
    plan: Plan = []
    if _is_domain_account(ctx, host, domain):
        dc = ctx.dc(client)
        assert dc is not None
        known = ctx.person_named(client, account)
        if console:
            event_id, kerberos_status = KERBEROS_FAILURES.get(code, (4771, "0x18"))
            if event_id == 4771:
                plan.append((dc, 4771, {
                    "TargetUserName": account, "TargetSid": ctx.account_sid(host, account, domain),
                    "ServiceName": f"krbtgt/{client.ad_domain}", "TicketOptions": "0x40810010",
                    "Status": kerberos_status, "PreAuthType": "2", "IpAddress": f"::ffff:{host.ip}",
                    "IpPort": ctx.port()}))
            else:
                plan.append((dc, 4768, {
                    "TargetUserName": account, "TargetDomainName": ctx.realm(client),
                    "TargetSid": ctx.account_sid(host, account, domain) if known else NULL_SID,
                    "ServiceName": f"krbtgt/{ctx.realm(client)}", "ServiceSid": NULL_SID, "TicketOptions": "0x40810010",
                    "Status": kerberos_status, "TicketEncryptionType": "0xffffffff", "PreAuthType": "-",
                    "IpAddress": f"::ffff:{host.ip}", "IpPort": ctx.port()}))
        else:
            plan.append((dc, 4776, {"TargetUserName": account, "Workstation": src_name, "Status": code}))
    elif host.logs_endpoint and not console:
        plan.append((host, 4776, {"TargetUserName": account, "Workstation": src_name, "Status": code}))
    if host.logs_endpoint:
        common = {"TargetUserSid": NULL_SID, "TargetUserName": account, "TargetDomainName": domain, "Status": status,
                  "FailureReason": FAILURE_REASONS.get(code, "%%2313"), "SubStatus": sub_status,
                  "LogonType": logon_type}
        if console or logon_type == "10":
            plan.append((host, 4625, {
                **machine_subject(ctx, host), **common, "LogonProcessName": "User32 ",
                "AuthenticationPackageName": "Negotiate", "WorkstationName": host.name,
                "ProcessId": hex(ctx.procs.service(host, WINLOGON).pid), "ProcessName": WINLOGON,
                "IpAddress": "127.0.0.1" if console else src_ip or "-", "IpPort": "0"}))
        else:
            plan.append((host, 4625, {
                **NULL_SUBJECT, **common, "LogonProcessName": "NtLmSsp ", "AuthenticationPackageName": "NTLM",
                "WorkstationName": src_name, "IpAddress": src_ip or "-", "IpPort": ctx.port() if src_ip else "0"}))
    return emit(ctx, at, plan)


def account_lockout(ctx: ActionContext, person: Person, at: datetime, caller_host: Host) -> EventGroup:
    """Too many bad passwords: the PDC emulator logs 4740, naming the computer the attempts came from."""
    client = ctx.world.client(person.client)
    pdc = ctx.pdc(client)
    if pdc is None:
        raise ValueError(f"{client.name} has no Active Directory account to lock out")
    return emit(ctx, at, [(pdc, 4740, {"TargetUserName": person.sam, "TargetDomainName": caller_host.name,
                                       "TargetSid": ctx.sid(person), **machine_subject(ctx, pdc)})])
