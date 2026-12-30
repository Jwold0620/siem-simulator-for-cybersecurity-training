"""Administrative changes: group membership, accounts, services, scheduled tasks and clearing the log."""
from __future__ import annotations

from datetime import datetime
from xml.sax.saxutils import escape

from siemsim.actions.context import ActionContext
from siemsim.actions.logon import SYSTEM_SID, Plan, emit, machine_subject
from siemsim.formats.event import EventGroup
from siemsim.world.model import Client, Host

# Event ID, and the group's SID (built-in groups) or RID in the domain.
GROUPS: dict[str, tuple[int, str | int]] = {
    "Administrators": (4732, "S-1-5-32-544"), "Remote Desktop Users": (4732, "S-1-5-32-555"),
    "Backup Operators": (4732, "S-1-5-32-551"), "Remote Management Users": (4732, "S-1-5-32-580"),
    "Domain Admins": (4728, 512), "Domain Users": (4728, 513),
    "Enterprise Admins": (4756, 519), "Schema Admins": (4756, 518),
}
NEW_ACCOUNT = {"PrivilegeList": "-", "DisplayName": "%%1793", "UserPrincipalName": "-", "HomeDirectory": "%%1793",
               "HomePath": "%%1793", "ScriptPath": "%%1793", "ProfilePath": "%%1793", "UserWorkstations": "%%1793",
               "PasswordLastSet": "%%1794", "AccountExpires": "%%1794", "PrimaryGroupId": "513",
               "AllowedToDelegateTo": "-", "OldUacValue": "0x0", "NewUacValue": "0x15",
               "UserAccountControl": "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084", "UserParameters": "%%1793",
               "SidHistory": "-", "LogonHours": "%%1797"}
TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>{date}</Date>
    <Author>{author}</Author>
    <URI>{uri}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>{arguments}
    </Exec>
  </Actions>
</Task>"""


def _subject(ctx: ActionContext, host: Host, account: str, domain: str, at: datetime) -> dict[str, str]:
    if ctx.account_sid(host, account, domain) == SYSTEM_SID:  # an agent acting as the computer itself
        return machine_subject(ctx, host)
    return {"SubjectUserSid": ctx.account_sid(host, account, domain), "SubjectUserName": account,
            "SubjectDomainName": domain, "SubjectLogonId": ctx.logon_id(host, account, ctx.local_day(at))}


def _logged(host: Host, plan: Plan, ctx: ActionContext, at: datetime) -> EventGroup:
    return emit(ctx, at, plan) if host.logs_endpoint else EventGroup(())


def _on_dc(host: Host) -> bool:
    return "dc" in host.roles


def department_groups(client: Client) -> tuple[str, ...]:
    """Each department has a global security group of the same name, created after the people and computers."""
    return tuple(dict.fromkeys(p.department for p in client.people)) if client.ad_domain else ()


def _group(client: Client, group: str) -> tuple[int, str | int]:
    if group in GROUPS:
        return GROUPS[group]
    departments = department_groups(client)
    if group not in departments:
        raise ValueError(f"unknown group {group!r}")
    return 4728, 1104 + len(client.people) + len(client.hosts) + departments.index(group)


def group_member_added(ctx: ActionContext, actor_account: str, actor_domain: str, member: str, group: str,
                       host: Host, at: datetime) -> EventGroup:
    """An account joins a group: 4732 local, 4728 global, 4756 universal. Domain groups change on a DC."""
    client = ctx.client_of(host)
    event_id, identity = _group(client, group)
    member_name, member_domain = ctx.split_account(host, member)
    if isinstance(identity, int):
        if not (client.ad_domain and _on_dc(host)):
            raise ValueError(f"{group} is a domain group; it changes on a domain controller")
        target_sid, target_domain = f"{ctx.domain_sid(client)}-{identity}", client.ad_domain
    else:
        target_sid, target_domain = identity, "Builtin"
    member_dn = "-"
    if client.ad_fqdn and _on_dc(host) and member_domain.upper() == (client.ad_domain or "").upper():
        person = ctx.person_named(client, member_name)
        member_dn = (f"CN={person.display_name if person else member_name},CN=Users,"
                     + ",".join(f"DC={part}" for part in client.ad_fqdn.split(".")))
    return _logged(host, [(host, event_id, {
        "MemberName": member_dn, "MemberSid": ctx.account_sid(host, member_name, member_domain),
        "TargetUserName": group, "TargetDomainName": target_domain, "TargetSid": target_sid,
        **_subject(ctx, host, actor_account, actor_domain, at), "PrivilegeList": "-"})], ctx, at)


def _account_target(ctx: ActionContext, host: Host, account: str) -> dict[str, str]:
    client = ctx.client_of(host)
    domain = client.ad_domain if client.ad_domain and _on_dc(host) else host.name
    return {"TargetUserName": account, "TargetDomainName": domain,
            "TargetSid": ctx.account_sid(host, account, domain)}


def user_created(ctx: ActionContext, actor_account: str, actor_domain: str, new_account: str, host: Host,
                 at: datetime) -> EventGroup:
    """A new account, created the way `net user /add` does it: created, password set, enabled."""
    target = {**_account_target(ctx, host, new_account), **_subject(ctx, host, actor_account, actor_domain, at)}
    return _logged(host, [(host, 4720, {**target, "SamAccountName": new_account, **NEW_ACCOUNT}),
                          (host, 4724, target), (host, 4722, target)], ctx, at)


def password_reset(ctx: ActionContext, actor_account: str, actor_domain: str, target_account: str, host: Host,
                   at: datetime) -> EventGroup:
    target = {**_account_target(ctx, host, target_account), **_subject(ctx, host, actor_account, actor_domain, at)}
    return _logged(host, [(host, 4724, target)], ctx, at)


def account_disabled(ctx: ActionContext, actor_account: str, actor_domain: str, target_account: str, host: Host,
                     at: datetime) -> EventGroup:
    """An admin disables an account (4725): a domain account on a DC, a local one on its own computer."""
    target = {**_account_target(ctx, host, target_account), **_subject(ctx, host, actor_account, actor_domain, at)}
    return _logged(host, [(host, 4725, target)], ctx, at)


def service_installed(ctx: ActionContext, host: Host, service_name: str, image_path: str, account: str,
                      at: datetime, start_type: str = "3") -> EventGroup:
    """`account` (DOMAIN\\name) installs a service that runs as LocalSystem (4697). start_type is 2 for a service
    that starts with Windows, 3 for one started on demand."""
    name, domain = ctx.split_account(host, account)
    return _logged(host, [(host, 4697, {
        **_subject(ctx, host, name, domain, at), "ServiceName": service_name, "ServiceFileName": image_path,
        "ServiceType": "0x10", "ServiceStartType": start_type, "ServiceAccount": "LocalSystem"})], ctx, at)


def _split_command(command: str) -> tuple[str, str]:
    if command.startswith('"'):
        exe, _, rest = command[1:].partition('"')
        return exe, rest.strip()
    exe, _, rest = command.partition(" ")
    return exe, rest.strip()


def scheduled_task_created(ctx: ActionContext, host: Host, actor_account: str, task_name: str, command: str,
                           at: datetime) -> EventGroup:
    """A scheduled task that runs `command` at logon (4698, with the task's XML in TaskContent)."""
    name, domain = ctx.split_account(host, actor_account)
    exe, arguments = _split_command(command)
    content = TASK_XML.format(
        date=at.astimezone(ctx.tz).strftime("%Y-%m-%dT%H:%M:%S"), author=escape(f"{domain}\\{name}"),
        uri=escape(f"\\{task_name}"), command=escape(exe),
        arguments=f"\n      <Arguments>{escape(arguments)}</Arguments>" if arguments else "")
    return _logged(host, [(host, 4698, {**_subject(ctx, host, name, domain, at), "TaskName": f"\\{task_name}",
                                        "TaskContent": content})], ctx, at)


def log_cleared(ctx: ActionContext, host: Host, actor_account: str, at: datetime) -> EventGroup:
    name, domain = ctx.split_account(host, actor_account)
    return _logged(host, [(host, 1102, _subject(ctx, host, name, domain, at))], ctx, at)
