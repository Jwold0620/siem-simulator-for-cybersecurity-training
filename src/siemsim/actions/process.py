"""Processes and what they do: Security 4688 and Sysmon process, access, file, registry and PowerShell events."""
from __future__ import annotations

import hashlib
import ntpath
from datetime import date, datetime
from typing import NamedTuple

from siemsim.actions.context import (BOOT, SYSTEM, WELL_KNOWN_LOGON_IDS, WELL_KNOWN_SIDS, ActionContext, ProcInfo,
                                     group, stable, stable_guid)
from siemsim.formats.event import EventGroup
from siemsim.formats.schemas import POWERSHELL, SECURITY, SYSMON
from siemsim.formats.winxml import render_powershell, render_security, render_sysmon
from siemsim.world.model import Host

SCRIPT_BLOCK_CHARS = 16_000
# MandatoryLabel and TokenElevationType for each integrity level.
INTEGRITY = {"Low": ("S-1-16-4096", "%%1938"), "Medium": ("S-1-16-8192", "%%1938"),
             "High": ("S-1-16-12288", "%%1937"), "System": ("S-1-16-16384", "%%1936")}
_MS, _WINDOWS, _BUILD = "Microsoft Corporation", "Microsoft® Windows® Operating System", "10.0.22621.4541 (WinBuild.160101.0800)"
_OFFICE = "16.0.18129.20158"
RMM_AGENT = r"C:\Program Files (x86)\NinjaRMMAgent\NinjaRMMAgent.exe"  # the MSP's agent, on every PC it manages

# Version resources Sysmon reports: FileVersion, Description, Product, Company, OriginalFileName.
IMAGES: dict[str, tuple[str, str, str, str, str]] = {
    "explorer.exe": (_BUILD, "Windows Explorer", _WINDOWS, _MS, "EXPLORER.EXE"),
    "cmd.exe": (_BUILD, "Windows Command Processor", _WINDOWS, _MS, "Cmd.Exe"),
    "powershell.exe": ("10.0.22621.3672 (WinBuild.160101.0800)", "Windows PowerShell", _WINDOWS, _MS, "PowerShell.EXE"),
    "conhost.exe": (_BUILD, "Console Window Host", _WINDOWS, _MS, "CONHOST.EXE"),
    "svchost.exe": (_BUILD, "Host Process for Windows Services", _WINDOWS, _MS, "svchost.exe"),
    "services.exe": (_BUILD, "Services and Controller app", _WINDOWS, _MS, "services.exe"),
    "lsass.exe": (_BUILD, "Local Security Authority Process", _WINDOWS, _MS, "lsass.exe"),
    "winlogon.exe": (_BUILD, "Windows Logon Application", _WINDOWS, _MS, "WINLOGON.EXE"),
    "taskhostw.exe": (_BUILD, "Host Process for Windows Tasks", _WINDOWS, _MS, "taskhostw.exe"),
    "rundll32.exe": (_BUILD, "Windows host process (Rundll32)", _WINDOWS, _MS, "RUNDLL32.EXE"),
    "regsvr32.exe": (_BUILD, "Microsoft(C) Register Server", _WINDOWS, _MS, "REGSVR32.EXE"),
    "mshta.exe": ("11.00.22621.4541 (WinBuild.160101.0800)", "Microsoft (R) HTML Application host",
                  "Internet Explorer", _MS, "MSHTA.EXE"),
    "wscript.exe": ("5.812.10240.16384", "Microsoft ® Windows Based Script Host", _WINDOWS, _MS, "wscript.exe"),
    "cscript.exe": ("5.812.10240.16384", "Microsoft ® Console Based Script Host", _WINDOWS, _MS, "cscript.exe"),
    "schtasks.exe": (_BUILD, "Task Scheduler Configuration Tool", _WINDOWS, _MS, "schtasks.exe"),
    "sc.exe": (_BUILD, "Service Control Manager Configuration Tool", _WINDOWS, _MS, "sc.exe"),
    "net.exe": (_BUILD, "Net Command", _WINDOWS, _MS, "net.exe"),
    "net1.exe": (_BUILD, "Net Command", _WINDOWS, _MS, "net1.exe"),
    "whoami.exe": (_BUILD, "whoami - displays logged on user information", _WINDOWS, _MS, "whoami.exe"),
    "ipconfig.exe": (_BUILD, "IP Configuration Utility", _WINDOWS, _MS, "ipconfig.exe"),
    "systeminfo.exe": (_BUILD, "Displays system information", _WINDOWS, _MS, "sysinfo.exe"),
    "nltest.exe": (_BUILD, "Microsoft® Logon Server Test Utility", _WINDOWS, _MS, "nltestrk.exe"),
    "certutil.exe": (_BUILD, "CertUtil.exe", _WINDOWS, _MS, "CertUtil.exe"),
    "wmic.exe": (_BUILD, "WMI Commandline Utility", _WINDOWS, _MS, "wmic.exe"),
    "msiexec.exe": ("5.0.22621.4541 (WinBuild.160101.0800)", "Windows® installer", _WINDOWS, _MS, "msiexec.exe"),
    "winword.exe": (_OFFICE, "Microsoft Word", "Microsoft Office", _MS, "WinWord.exe"),
    "excel.exe": (_OFFICE, "Microsoft Excel", "Microsoft Office", _MS, "Excel.exe"),
    "outlook.exe": (_OFFICE, "Microsoft Outlook", "Microsoft Office", _MS, "Outlook.exe"),
    "powerpnt.exe": (_OFFICE, "Microsoft PowerPoint", "Microsoft Office", _MS, "POWERPNT.EXE"),
    "msedge.exe": ("131.0.2903.112", "Microsoft Edge", "Microsoft Edge", _MS, "msedge.exe"),
    "chrome.exe": ("131.0.6778.205", "Google Chrome", "Google Chrome", "Google LLC", "chrome.exe"),
    "ms-teams.exe": ("24335.206.3315.3057", "Microsoft Teams", "Microsoft Teams", _MS, "ms-teams.exe"),
    "psexec.exe": ("2.43", "Execute processes remotely", "Sysinternals PsExec", "Sysinternals - www.sysinternals.com",
                   "psexec.c"),
    "psexesvc.exe": ("2.43", "PsExec Service", "Sysinternals PsExec", "Sysinternals - www.sysinternals.com",
                     "psexesvc.exe"),
    "anydesk.exe": ("8.1.0", "AnyDesk", "AnyDesk", "AnyDesk Software GmbH", "AnyDesk.exe"),
    "onedrive.exe": ("24.226.1110.0004", "Microsoft OneDrive", "Microsoft OneDrive", _MS, "OneDrive.exe"),
    "acrobat.exe": ("24.5.20320.0", "Adobe Acrobat", "Adobe Acrobat", "Adobe Inc.", "Acrobat.exe"),
    # IT tooling: Windows servicing and admin consoles, the MSP's RMM agent and remote support, backup, deployment.
    "mousocoreworker.exe": (_BUILD, "MoUSO Core Worker Process", _WINDOWS, _MS, "MoUsoCoreWorker.exe"),
    "trustedinstaller.exe": (_BUILD, "Windows Modules Installer", _WINDOWS, _MS, "TrustedInstaller.exe"),
    "tiworker.exe": ("10.0.22621.4601 (WinBuild.160101.0800)", "Windows Modules Installer Worker", _WINDOWS, _MS,
                     "TiWorker.exe"),
    "mmc.exe": (_BUILD, "Microsoft Management Console", _WINDOWS, _MS, "MMC.EXE"),
    "servermanager.exe": (_BUILD, "Server Manager", _WINDOWS, _MS, "ServerManager.exe"),
    "taskmgr.exe": (_BUILD, "Task Manager", _WINDOWS, _MS, "Taskmgr.exe"),
    "ninjarmmagent.exe": ("6.0.4237", "NinjaRMMAgent", "NinjaRMMAgent", "NinjaOne, LLC", "NinjaRMMAgent.exe"),
    "screenconnect.clientservice.exe": ("24.3.7.9067", "ScreenConnect Client Service", "ScreenConnect",
                                        "ConnectWise, LLC", "ScreenConnect.ClientService.exe"),
    "screenconnect.windowsclient.exe": ("24.3.7.9067", "ScreenConnect Client", "ScreenConnect", "ConnectWise, LLC",
                                        "ScreenConnect.WindowsClient.exe"),
    "veeam.backup.service.exe": ("12.2.0.334", "Veeam Backup Service", "Veeam Backup & Replication",
                                 "Veeam Software Group GmbH", "Veeam.Backup.Service.exe"),
    "veeam.backup.manager.exe": ("12.2.0.334", "Veeam Backup Manager", "Veeam Backup & Replication",
                                 "Veeam Software Group GmbH", "Veeam.Backup.Manager.exe"),
    "pdqdeployrunner-1.exe": ("19.4.79.0", "PDQ Deploy Runner", "PDQ Deploy", "PDQ.com Corporation",
                              "PDQDeployRunner.exe"),
    "armsvc.exe": ("1.824.460.1042", "Adobe Acrobat Update Service", "Adobe Acrobat Update Service", "Adobe Inc.",
                   "armsvc.exe"),
    "maintenanceservice.exe": ("133.0.0.9132", "Mozilla Maintenance Service", "Firefox", "Mozilla Foundation",
                               "maintenanceservice.exe"),
    "elevation_service.exe": ("131.0.6778.205", "Google Chrome", "Google Chrome", "Google LLC",
                              "elevation_service.exe"),
    "microsoftedgeupdate.exe": ("1.3.195.39", "Microsoft Edge Update", "Microsoft Edge Update", _MS,
                                "MicrosoftEdgeUpdate.exe"),
    # Line-of-business applications (fictional products).
    "chairside.exe": ("11.4.2.118", "Chairside Practice Manager", "Chairside", "Chairside Dental Systems",
                      "Chairside.exe"),
    "caseledger.exe": ("2024.3.1.7", "CaseLedger", "CaseLedger Practice Management", "CaseLedger Software LLC",
                       "CaseLedger.exe"),
    "donortrack.exe": ("8.2.0.4410", "DonorTrack", "DonorTrack CRM", "DonorTrack Inc.", "DonorTrack.exe"),
    "forgelineclient.exe": ("6.1.0.2211", "Forgeline ERP Client", "Forgeline ERP", "Forgeline Systems",
                            "ForgelineClient.exe"),
}
_UNKNOWN = ("-", "-", "-", "-", "-")


def image_info(image: str) -> dict[str, str]:
    version, description, product, company, original = IMAGES.get(ntpath.basename(image).lower(), _UNKNOWN)
    return {"FileVersion": version, "Description": description, "Product": product, "Company": company,
            "OriginalFileName": original}


def hashes(image: str) -> str:
    """The file's hashes as Sysmon reports them: known binaries hash the same everywhere, others by path."""
    name = ntpath.basename(image).lower()
    key = f"{name}:{IMAGES[name][0]}" if name in IMAGES else image.lower()
    digest = hashlib.sha256(key.encode()).hexdigest().upper()
    return f"MD5={digest[:32]},SHA256={digest},IMPHASH={hashlib.md5(key.encode()).hexdigest().upper()}"


def _is_service_account(user: str) -> bool:
    return user.upper() in WELL_KNOWN_SIDS


class Token(NamedTuple):
    """An account's logon session, as Security events name it."""
    sid: str
    name: str
    domain: str
    logon_id: str
    day: date


def token(ctx: ActionContext, host: Host, user: str, at: datetime, service_session: bool) -> Token:
    """The session a process of `user` (DOMAIN\\name) runs in. Service sessions start at boot, user ones each day."""
    key = user.upper()
    if key in WELL_KNOWN_SIDS:
        domain, name = user.split("\\", 1)
        if key == SYSTEM.upper():
            name, domain = f"{host.name}$", ctx.machine_domain(host)
        return Token(WELL_KNOWN_SIDS[key], name, domain, WELL_KNOWN_LOGON_IDS[key], BOOT.date())
    name, domain = ctx.split_account(host, user)
    day = BOOT.date() if service_session else ctx.local_day(at)
    return Token(ctx.account_sid(host, name, domain), name, domain, ctx.logon_id(host, name, day), day)


def process_start(ctx: ActionContext, host: Host, parent: ProcInfo, image: str, command_line: str, at: datetime,
                  user: str | None = None, integrity: str = "Medium") -> tuple[EventGroup, ProcInfo]:
    """A process starts: 4688 and Sysmon 1 on a logging host. `user` (DOMAIN\\name) defaults to the parent's.

    4688's Subject is the account that created the process; a process that runs as another account (a service's
    own account, runas) names that account in the Target fields.
    """
    user = user or parent.user
    child = ctx.procs.child(parent, host, image, command_line, user, at)
    if not host.logs_endpoint:
        return EventGroup(()), child
    label, elevation = INTEGRITY[integrity]
    service_session = _is_service_account(parent.user) or _is_service_account(user)
    creator = token(ctx, host, parent.user, at, service_session)
    account = creator if user.lower() == parent.user.lower() else token(ctx, host, user, at, service_session)
    target = {} if account is creator else {"TargetUserSid": account.sid, "TargetUserName": account.name,
                                             "TargetDomainName": account.domain, "TargetLogonId": account.logon_id}
    first, second = ctx.times(at, 2)
    security = render_security(first, host, 4688, ctx.record(host, SECURITY), {
        "SubjectUserSid": creator.sid, "SubjectUserName": creator.name, "SubjectDomainName": creator.domain,
        "SubjectLogonId": creator.logon_id, **target, "NewProcessId": hex(child.pid), "NewProcessName": image,
        "TokenElevationType": elevation, "ProcessId": hex(parent.pid), "CommandLine": command_line,
        "ParentProcessName": parent.image, "MandatoryLabel": label})
    sysmon = render_sysmon(second, host, 1, ctx.record(host, SYSMON), {
        "ProcessGuid": child.guid, "ProcessId": str(child.pid), "Image": image, **image_info(image),
        "CommandLine": command_line,
        "CurrentDirectory": "C:\\Windows\\system32\\" if service_session else f"C:\\Users\\{account.name}\\",
        "User": user, "LogonGuid": ctx.logon_guid(host, account.logon_id, account.day), "LogonId": account.logon_id,
        "TerminalSessionId": "0" if service_session else "1", "IntegrityLevel": integrity, "Hashes": hashes(image),
        "ParentProcessGuid": parent.guid, "ParentProcessId": str(parent.pid), "ParentImage": parent.image,
        "ParentCommandLine": parent.command_line, "ParentUser": parent.user})
    return group([security, sysmon]), child


def powershell_script(ctx: ActionContext, host: Host, user: str, script_text: str, at: datetime) -> EventGroup:
    """Script block logging: one 4104 per 16,000 characters, all sharing the block's ScriptBlockId."""
    if not host.logs_endpoint:
        return EventGroup(())
    name, domain = ctx.split_account(host, user)
    sid = ctx.account_sid(host, name, domain)
    parts = [script_text[i:i + SCRIPT_BLOCK_CHARS] for i in range(0, len(script_text), SCRIPT_BLOCK_CHARS)] or [""]
    block = stable_guid(ctx.world.seed, "scriptblock", host.name, user, at.isoformat(), len(script_text), script_text[:256])
    return group([render_powershell(t, host, ctx.record(host, POWERSHELL), part, block, number, len(parts), user_sid=sid)
                  for number, (t, part) in enumerate(zip(ctx.times(at, len(parts)), parts), start=1)])


def _sysmon(ctx: ActionContext, host: Host, event_id: int, at: datetime, data: dict[str, str]) -> EventGroup:
    if not host.logs_endpoint:
        return EventGroup(())
    return group([render_sysmon(ctx.times(at, 1)[0], host, event_id, ctx.record(host, SYSMON), data)])


def process_access(ctx: ActionContext, host: Host, source: ProcInfo, target_image: str, granted_access: str,
                   at: datetime) -> EventGroup:
    """One process opens another (Sysmon 10), such as a credential dumper opening lsass.exe."""
    target = ctx.procs.service(host, target_image)
    offset = stable(source.guid, target_image, at.isoformat())
    return _sysmon(ctx, host, 10, at, {
        "SourceProcessGUID": source.guid, "SourceProcessId": str(source.pid),
        "SourceThreadId": str(source.pid + 4 + offset % 400 * 4), "SourceImage": source.image,
        "TargetProcessGUID": target.guid, "TargetProcessId": str(target.pid), "TargetImage": target_image,
        "GrantedAccess": granted_access,
        "CallTrace": (r"C:\Windows\SYSTEM32\ntdll.dll+9d4c4|C:\Windows\System32\KERNELBASE.dll+2c13e|"
                      f"{source.image}+{offset % 0xFFFFF:x}"),
        "SourceUser": source.user, "TargetUser": target.user})


def file_created(ctx: ActionContext, host: Host, proc: ProcInfo, path: str, at: datetime) -> EventGroup:
    return _sysmon(ctx, host, 11, at, {"ProcessGuid": proc.guid, "ProcessId": str(proc.pid), "Image": proc.image,
                                       "TargetFilename": path, "User": proc.user})


def registry_set(ctx: ActionContext, host: Host, proc: ProcInfo, key: str, value: str, at: datetime) -> EventGroup:
    return _sysmon(ctx, host, 13, at, {"EventType": "SetValue", "ProcessGuid": proc.guid, "ProcessId": str(proc.pid),
                                       "Image": proc.image, "TargetObject": key, "Details": value, "User": proc.user})
