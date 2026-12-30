from datetime import timedelta

import pytest

from siemsim.actions.admin import (account_disabled, group_member_added, log_cleared, password_reset,
                                   scheduled_task_created, service_installed, user_created)
from siemsim.actions.logon import (account_lockout, failed_logon, interactive_logon, logoff, network_logon,
                                   rdp_logoff, rdp_logon)
from siemsim.actions.process import (file_created, image_info, powershell_script, process_access, process_start,
                                     registry_set)
from siemsim.formats.validate import parse_fields, validate

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def events_by_code(group):
    out = {}
    for event in group.events:
        out.setdefault(parse_fields(event)["EventID"], []).append(event)
    return out


def assert_sound(group):
    assert group.events
    for event in group.events:
        assert validate(event) == [], (event.host, validate(event))
    times = [e.time for e in group.events]
    assert times == sorted(times) and times[-1] - times[0] <= timedelta(seconds=2)


def mfg_user(world, *, logging=True, role=("staff", "manager")):
    return next(p for p in world.client("mfg").people if p.workstation and p.role in role
                and world.host(p.workstation).logs_endpoint == logging)


def dcs(world):
    return {h.name for h in world.client("mfg").hosts if "dc" in h.roles}


def test_interactive_logon_domain_user(ctx, world, T):
    person = mfg_user(world)
    group = interactive_logon(ctx, person, world.host(person.workstation), T)
    assert_sound(group)
    by_code = events_by_code(group)
    (logon,) = by_code["4624"]
    fields = parse_fields(logon)
    assert logon.host == person.workstation
    assert (fields["LogonType"], fields["TargetUserName"], fields["TargetDomainName"]) == ("2", person.sam, "IRONVALE")
    (tgt,) = by_code["4768"]
    assert tgt.host in dcs(world) and parse_fields(tgt)["TargetUserName"] == person.sam
    assert parse_fields(tgt)["TargetDomainName"] == "CORP.IRONVALE.COM"
    assert parse_fields(tgt)["TargetSid"] == fields["TargetUserSid"]
    assert parse_fields(tgt)["IpAddress"] == f"::ffff:{world.host(person.workstation).ip}"
    (ticket,) = by_code["4769"]
    assert parse_fields(ticket)["LogonGuid"] == fields["LogonGuid"] != "{00000000-0000-0000-0000-000000000000}"
    assert "4672" not in by_code


def test_admin_logon_adds_special_privileges(ctx, world, T):
    admin = mfg_user(world, role=("it_admin",))
    by_code = events_by_code(interactive_logon(ctx, admin, world.host(admin.workstation), T))
    (special,) = by_code["4672"]
    assert parse_fields(special)["SubjectLogonId"] == parse_fields(by_code["4624"][0])["TargetLogonId"]


def test_interactive_logon_cloud_user(ctx, world, T):
    person = next(p for p in world.client("dental").people if p.workstation)
    host = world.host(person.workstation)
    group = interactive_logon(ctx, person, host, T)
    assert_sound(group)
    assert {e.host for e in group.events} == {host.name}
    fields = parse_fields(events_by_code(group)["4624"][0])
    assert fields["TargetDomainName"] == "AzureAD"
    assert fields["TargetUserName"] == person.display_name.replace(" ", "")
    assert fields["TargetUserSid"].startswith("S-1-12-1-")


def test_nonlogging_workstation_only_dc_events(ctx, world, T):
    person = mfg_user(world, logging=False)
    group = interactive_logon(ctx, person, world.host(person.workstation), T)
    assert_sound(group)
    assert {e.host for e in group.events} <= dcs(world)
    assert "4768" in events_by_code(group)


def test_failed_logon_status_codes(ctx, world, T):
    person, fs01 = mfg_user(world), world.host("MFG-FS01")
    ws = world.host(person.workstation)
    group = failed_logon(ctx, person.sam, "IRONVALE", fs01, T, ws.ip, 3, "0xC000006D", "0xC000006A")
    assert_sound(group)
    by_code = events_by_code(group)
    fields = parse_fields(by_code["4625"][0])
    assert (fields["Status"].lower(), fields["SubStatus"].lower(), fields["IpAddress"]) == ("0xc000006d", "0xc000006a", ws.ip)
    assert by_code["4625"][0].host == "MFG-FS01"
    assert fields["FailureReason"] == "%%2313"
    (ntlm,) = by_code["4776"]
    assert ntlm.host in dcs(world) and parse_fields(ntlm)["Status"].lower() == "0xc000006a"
    disabled = events_by_code(failed_logon(ctx, person.sam, "IRONVALE", fs01, T, ws.ip, 3, "0xc000006e", "0xc0000072"))
    assert parse_fields(disabled["4625"][0])["FailureReason"] == "%%2310"
    assert parse_fields(disabled["4776"][0])["Status"] == "0xc0000072"
    locked = events_by_code(failed_logon(ctx, person.sam, "IRONVALE", fs01, T, ws.ip, 3, "0xc0000234", "0x0"))
    assert parse_fields(locked["4625"][0])["FailureReason"] == "%%2307"
    assert parse_fields(locked["4776"][0])["Status"] == "0xc0000234"


def test_failed_console_logon_is_a_kerberos_preauth_failure(ctx, world, T):
    person = mfg_user(world)
    ws = world.host(person.workstation)
    by_code = events_by_code(failed_logon(ctx, person.sam, "IRONVALE", ws, T, "127.0.0.1", 2, "0xc000006d", "0xc000006a"))
    assert parse_fields(by_code["4771"][0])["Status"] == "0x18"
    unknown = events_by_code(failed_logon(ctx, "nosuchuser", "IRONVALE", ws, T, "127.0.0.1", 2, "0xc000006d", "0xc0000064"))
    assert parse_fields(unknown["4768"][0])["Status"] == "0x6"


def test_network_logons_authenticate_at_a_dc(ctx, world, T):
    person, fs01 = mfg_user(world), world.host("MFG-FS01")
    ws = world.host(person.workstation)
    kerberos = events_by_code(network_logon(ctx, person.sam, "IRONVALE", fs01, T, ws.ip, ws.name, "kerberos"))
    assert parse_fields(kerberos["4769"][0])["ServiceName"] == "MFG-FS01$"
    assert parse_fields(kerberos["4624"][0])["AuthenticationPackageName"] == "Kerberos"
    assert parse_fields(kerberos["4634"][0])["TargetLogonId"] == parse_fields(kerberos["4624"][0])["TargetLogonId"]
    ntlm = network_logon(ctx, person.sam, "IRONVALE", fs01, T, ws.ip, ws.name, "ntlm")
    assert_sound(ntlm)
    by_code = events_by_code(ntlm)
    assert parse_fields(by_code["4776"][0])["Workstation"] == ws.name and by_code["4776"][0].host in dcs(world)
    assert parse_fields(by_code["4624"][0])["WorkstationName"] == ws.name


def test_rdp_from_internet_to_standalone_server(ctx, world, T):
    server = world.host("LAW-SRV01")
    group = rdp_logon(ctx, "Administrator", "LAW-SRV01", server, T, "203.0.113.50")
    assert_sound(group)
    assert {e.host for e in group.events} == {"LAW-SRV01"}
    by_code = events_by_code(group)
    types = [parse_fields(e)["LogonType"] for e in by_code["4624"]]
    assert types == ["3", "10"]
    assert parse_fields(by_code["4624"][1])["IpAddress"] == "203.0.113.50"
    assert parse_fields(by_code["4624"][1])["TargetUserSid"].endswith("-500")
    assert "4776" in by_code and "4672" in by_code


def test_logoff_and_processes_share_the_session_logon_id(ctx, world, T):
    person = mfg_user(world)
    ws = world.host(person.workstation)
    session = parse_fields(events_by_code(interactive_logon(ctx, person, ws, T))["4624"][0])["TargetLogonId"]
    root = ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date())
    group, _ = process_start(ctx, ws, root, POWERSHELL, "powershell.exe -NoProfile", T + timedelta(minutes=5))
    by_code = events_by_code(group)
    assert parse_fields(by_code["4688"][0])["SubjectLogonId"] == session
    assert parse_fields(by_code["1"][0])["LogonId"] == session
    off = events_by_code(logoff(ctx, person, ws, T + timedelta(hours=8)))
    assert parse_fields(off["4634"][0])["TargetLogonId"] == session and "4647" in off


def test_account_lockout_names_the_caller_computer(ctx, world, T):
    person = mfg_user(world)
    group = account_lockout(ctx, person, T, world.host(person.workstation))
    assert_sound(group)
    (lockout,) = group.events
    assert lockout.host in dcs(world)
    assert (parse_fields(lockout)["TargetUserName"], parse_fields(lockout)["TargetDomainName"]) == (person.sam, person.workstation)
    with pytest.raises(ValueError):
        account_lockout(ctx, next(p for p in world.client("dental").people if p.workstation), T, world.host("LAW-SRV01"))


def test_process_start_links_parent_and_child(ctx, world, T):
    person = mfg_user(world)
    ws = world.host(person.workstation)
    parent = ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date())
    group, child = process_start(ctx, ws, parent, POWERSHELL, "powershell.exe -NoProfile -Command Get-Date", T)
    assert_sound(group)
    by_code = events_by_code(group)
    sysmon = parse_fields(by_code["1"][0])
    assert (sysmon["ParentProcessGuid"], sysmon["ProcessGuid"], sysmon["ParentImage"]) == (parent.guid, child.guid, parent.image)
    assert (sysmon["ProcessId"], sysmon["User"], sysmon["OriginalFileName"]) == (str(child.pid), parent.user, "PowerShell.EXE")
    security = parse_fields(by_code["4688"][0])
    assert (security["NewProcessName"], security["NewProcessId"], security["ProcessId"]) == (POWERSHELL, hex(child.pid), hex(parent.pid))
    assert security["ParentProcessName"] == parent.image and security["SubjectUserName"] == person.sam
    assert security["TargetUserName"] == "-" and sysmon["TerminalSessionId"] == "1"
    assert child.pid != parent.pid and child.user == parent.user
    assert ctx.procs.session_root(ws, parent.user, T.date()) == parent


def test_nonlogging_host_process_start_logs_nothing(ctx, world, T):
    person = mfg_user(world, logging=False)
    ws = world.host(person.workstation)
    group, child = process_start(ctx, ws, ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date()),
                                 POWERSHELL, "powershell.exe", T)
    assert group.events == () and child.image == POWERSHELL


def test_elevated_and_system_processes(ctx, world, T):
    fs01 = world.host("MFG-FS01")
    services = ctx.procs.service(fs01, r"C:\Windows\System32\services.exe")
    group, child = process_start(ctx, fs01, services, r"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs", T,
                                 integrity="System")
    security = parse_fields(events_by_code(group)["4688"][0])
    assert (security["SubjectUserSid"], security["SubjectUserName"], security["MandatoryLabel"]) == ("S-1-5-18", "MFG-FS01$", "S-1-16-16384")
    assert child.user == "NT AUTHORITY\\SYSTEM" and security["TargetUserName"] == "-"
    assert parse_fields(events_by_code(group)["1"][0])["LogonId"] == "0x3e7"


def test_process_started_as_another_account_names_creator_and_account(ctx, world, T):
    sql = world.host("MFG-SQL01")
    services = ctx.procs.service(sql, r"C:\Windows\System32\services.exe")
    image = r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe"
    group, child = process_start(ctx, sql, services, image, f'"{image}" -sMSSQLSERVER', T, user="IRONVALE\\svc_sql",
                                 integrity="High")
    assert_sound(group)
    by_code = events_by_code(group)
    security, sysmon = parse_fields(by_code["4688"][0]), parse_fields(by_code["1"][0])
    svc_sql = next(p for p in world.client("mfg").people if p.sam == "svc_sql")
    assert (security["SubjectUserSid"], security["SubjectUserName"], security["SubjectLogonId"]) == ("S-1-5-18", "MFG-SQL01$", "0x3e7")
    assert (security["TargetUserSid"], security["TargetUserName"], security["TargetDomainName"]) == (ctx.sid(svc_sql), "svc_sql", "IRONVALE")
    assert security["TargetLogonId"] == sysmon["LogonId"] != "0x3e7" and sysmon["TerminalSessionId"] == "0"
    assert (sysmon["User"], sysmon["ParentUser"], child.user) == ("IRONVALE\\svc_sql", "NT AUTHORITY\\SYSTEM", "IRONVALE\\svc_sql")
    later, _ = process_start(ctx, sql, services, image, image, T + timedelta(days=3), user="IRONVALE\\svc_sql")
    assert parse_fields(events_by_code(later)["4688"][0])["TargetLogonId"] == security["TargetLogonId"]


def test_powershell_script_splits_long_scripts(ctx, world, T):
    script = ("Get-ChildItem -Path C:\\Shares -Recurse | Where-Object { $_.Length -gt 1MB } | Select-Object FullName\n" * 500)[:40_000]
    group = powershell_script(ctx, world.host("MFG-SQL01"), "IRONVALE\\svc_sql", script, T)
    assert_sound(group)
    parts = [parse_fields(e) for e in group.events]
    assert [p["MessageNumber"] for p in parts] == ["1", "2", "3"] and {p["MessageTotal"] for p in parts} == {"3"}
    assert len({p["ScriptBlockId"] for p in parts}) == 1
    assert "".join(p["ScriptBlockText"] for p in parts) == script


def test_sysmon_access_file_and_registry_events(ctx, world, T):
    person = mfg_user(world)
    ws = world.host(person.workstation)
    root = ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date())
    _, tool = process_start(ctx, ws, root, r"C:\Users\Public\svc.exe", r"C:\Users\Public\svc.exe", T)
    access = parse_fields(process_access(ctx, ws, tool, r"C:\Windows\system32\lsass.exe", "0x1010", T).events[0])
    assert (access["SourceProcessGUID"], access["TargetImage"], access["GrantedAccess"]) == (tool.guid, r"C:\Windows\system32\lsass.exe", "0x1010")
    assert access["TargetProcessGUID"] == ctx.procs.service(ws, r"C:\Windows\system32\lsass.exe").guid
    created = file_created(ctx, ws, tool, r"C:\Users\Public\out.dmp", T)
    key = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    run_key = registry_set(ctx, ws, tool, key, r"C:\Users\Public\svc.exe", T)
    for group in (created, run_key):
        assert_sound(group)
    assert parse_fields(created.events[0])["TargetFilename"] == r"C:\Users\Public\out.dmp"
    assert parse_fields(run_key.events[0])["TargetObject"] == key


def test_admin_actions_event_codes(ctx, world, T):
    admin = mfg_user(world, role=("it_admin",))
    dc, fs01 = world.host("MFG-DC01"), world.host("MFG-FS01")
    def codes(group):
        assert_sound(group)
        return [parse_fields(e)["EventID"] for e in group.events]
    assert codes(group_member_added(ctx, admin.sam, "IRONVALE", "svc_backup", "Administrators", fs01, T)) == ["4732"]
    assert codes(group_member_added(ctx, admin.sam, "IRONVALE", "svc_backup", "Domain Admins", dc, T)) == ["4728"]
    assert codes(group_member_added(ctx, admin.sam, "IRONVALE", "svc_backup", "Enterprise Admins", dc, T)) == ["4756"]
    assert codes(user_created(ctx, admin.sam, "IRONVALE", "helpdesk2", dc, T)) == ["4720", "4724", "4722"]
    assert codes(password_reset(ctx, admin.sam, "IRONVALE", "svc_backup", dc, T)) == ["4724"]
    installed = service_installed(ctx, fs01, "PSEXESVC", r"%SystemRoot%\PSEXESVC.exe", f"IRONVALE\\{admin.sam}", T)
    assert codes(installed) == ["4697"]
    assert parse_fields(installed.events[0])["ServiceFileName"] == r"%SystemRoot%\PSEXESVC.exe"
    assert parse_fields(installed.events[0])["SubjectUserName"] == admin.sam
    assert codes(scheduled_task_created(ctx, fs01, admin.sam, "Updater", r"C:\Users\Public\svc.exe --quiet", T)) == ["4698"]
    assert codes(log_cleared(ctx, fs01, admin.sam, T)) == ["1102"]


def test_group_change_names_group_and_member(ctx, world, T):
    admin = mfg_user(world, role=("it_admin",))
    dc = world.host("MFG-DC01")
    member = next(p for p in world.client("mfg").people if p.sam == "svc_backup")
    fields = parse_fields(group_member_added(ctx, admin.sam, "IRONVALE", "svc_backup", "Domain Admins", dc, T).events[0])
    assert (fields["TargetUserName"], fields["SubjectUserName"]) == ("Domain Admins", admin.sam)
    assert fields["TargetSid"].endswith("-512") and fields["MemberSid"] == ctx.sid(member)
    assert fields["MemberName"].startswith(f"CN={member.display_name},") and fields["MemberName"].endswith("DC=corp,DC=ironvale,DC=com")
    local = parse_fields(group_member_added(ctx, admin.sam, "IRONVALE", "svc_backup", "Administrators", world.host("MFG-FS01"), T).events[0])
    assert (local["TargetSid"], local["TargetDomainName"], local["MemberName"]) == ("S-1-5-32-544", "Builtin", "-")


def test_task_content_carries_the_command(ctx, world, T):
    fields = parse_fields(scheduled_task_created(ctx, world.host("MFG-FS01"), "svc_backup", "Updater",
                                                 r"C:\Users\Public\svc.exe --quiet", T).events[0])
    assert fields["TaskName"] == "\\Updater"
    assert r"<Command>C:\Users\Public\svc.exe</Command>" in fields["TaskContent"]
    assert "<Arguments>--quiet</Arguments>" in fields["TaskContent"]


def test_record_ids_increase_across_actions(ctx, world, T):
    person, fs01 = mfg_user(world), world.host("MFG-FS01")
    ws = world.host(person.workstation)
    groups = [network_logon(ctx, person.sam, "IRONVALE", fs01, T + timedelta(seconds=i), ws.ip, ws.name, "kerberos")
              for i in range(3)]
    seen = {}
    for group in groups:
        for event in group.events:
            seen.setdefault((event.host, event.source), []).append(int(parse_fields(event)["EventRecordID"]))
    for ids in seen.values():
        assert ids == list(range(ids[0], ids[0] + len(ids)))


def test_identities_survive_a_new_context(ctx, world, tz, T):
    from random import Random

    from siemsim.actions.context import ActionContext, ProcessTable
    from siemsim.formats.records import RecordCounter

    other = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(99))
    person = mfg_user(world)
    ws = world.host(person.workstation)
    assert other.sid(person) == ctx.sid(person) and other.object_id(person) == ctx.object_id(person)
    assert other.logon_id(ws, person.sam, T.date()) == ctx.logon_id(ws, person.sam, T.date())
    assert other.procs.service(ws, r"C:\Windows\system32\lsass.exe") == ctx.procs.service(ws, r"C:\Windows\system32\lsass.exe")
    assert len({ctx.sid(p) for p in world.client("mfg").people}) == len(world.client("mfg").people)


def test_sysmon_logon_guid_embeds_the_session_logon_id(ctx, world, T):
    person = mfg_user(world)
    ws = world.host(person.workstation)
    group, _ = process_start(ctx, ws, ctx.procs.session_root(ws, f"IRONVALE\\{person.sam}", T.date()),
                             POWERSHELL, "powershell.exe", T)
    assert_sound(group)
    sysmon = parse_fields(events_by_code(group)["1"][0])
    *_, high, low = sysmon["LogonGuid"].strip("{}").split("-")
    assert int.from_bytes(bytes.fromhex(high + low), "little") == int(sysmon["LogonId"], 16)


def test_a_file_hashes_the_same_on_every_host(ctx, world, T):
    def sysmon_hashes(host_name, image):
        host = world.host(host_name)
        group, _ = process_start(ctx, host, ctx.procs.service(host, r"C:\Windows\System32\services.exe"), image, image, T,
                                 integrity="System")
        return parse_fields(events_by_code(group)["1"][0])["Hashes"]
    dropped = r"C:\Users\Public\svc.exe"
    assert sysmon_hashes("MFG-FS01", POWERSHELL) == sysmon_hashes("MFG-SQL01", POWERSHELL)
    assert sysmon_hashes("MFG-FS01", dropped) == sysmon_hashes("MFG-SQL01", dropped) != sysmon_hashes("MFG-FS01", POWERSHELL)


def test_msp_technicians_are_admins_on_client_servers(ctx, world, T):
    tech = world.msp.people[0]
    app = world.host("MFG-APP01")
    codes = events_by_code(rdp_logon(ctx, tech.sam, "IRONVALE", app, T, "10.212.134.203"))
    session = next(parse_fields(e) for e in codes["4624"] if parse_fields(e)["LogonType"] == "10")
    assert session["ElevatedToken"] == "%%1842"
    assert parse_fields(codes["4672"][0])["SubjectUserName"] == tech.sam
    assert ctx.is_admin(world.client("law"), tech.sam.upper()) and not ctx.is_admin(world.client("law"), "nobody")


def test_rdp_logoff_ends_the_session(ctx, world, T):
    tech = world.msp.people[1]
    server = world.host("LAW-SRV01")
    logon = events_by_code(rdp_logon(ctx, tech.sam, server.name, server, T, "10.212.134.204"))
    session = next(parse_fields(e) for e in logon["4624"] if parse_fields(e)["LogonType"] == "10")
    out = rdp_logoff(ctx, tech.sam, server.name, server, T + timedelta(minutes=25))
    assert_sound(out)
    codes = events_by_code(out)
    assert set(codes) == {"4647", "4634"}
    ended = parse_fields(codes["4634"][0])
    assert ended["LogonType"] == "10" and ended["TargetLogonId"] == session["TargetLogonId"]
    assert ended["TargetUserSid"] == session["TargetUserSid"]


def test_account_disabled_logs_4725(ctx, world, T):
    mfg = world.client("mfg")
    admin = next(p for p in mfg.people if p.role == "it_admin")
    leaver = next(p for p in mfg.people if p.leaves)
    out = account_disabled(ctx, admin.sam, "IRONVALE", leaver.sam, world.host("MFG-DC01"), T)
    assert_sound(out)
    (event,) = out.events
    f = parse_fields(event)
    assert (f["EventID"], f["TargetUserName"], f["TargetDomainName"], f["SubjectUserName"]) == (
        "4725", leaver.sam, "IRONVALE", admin.sam)
    assert f["TargetSid"] == ctx.sid(leaver)


def test_department_groups_are_global_groups(ctx, world, T):
    mfg = world.client("mfg")
    admin = next(p for p in mfg.people if p.role == "it_admin")
    hire = next(p for p in mfg.people if p.hired and p.department == "Engineering")
    dc = world.host("MFG-DC01")
    out = group_member_added(ctx, admin.sam, "IRONVALE", hire.sam, "Engineering", dc, T)
    assert_sound(out)
    f = parse_fields(out.events[0])
    assert (f["EventID"], f["TargetUserName"], f["TargetDomainName"]) == ("4728", "Engineering", "IRONVALE")
    rid = int(f["TargetSid"].rsplit("-", 1)[1])
    assert f["TargetSid"].startswith(ctx.domain_sid(mfg)) and rid >= 1104 + len(mfg.people) + len(mfg.hosts)
    again = group_member_added(ctx, admin.sam, "IRONVALE", hire.sam, "Engineering", dc, T)
    assert parse_fields(again.events[0])["TargetSid"] == f["TargetSid"]
    with pytest.raises(ValueError):
        group_member_added(ctx, admin.sam, "IRONVALE", hire.sam, "Skunkworks", dc, T)


def test_service_installed_by_system_names_the_computer(ctx, world, T):
    ws = next(h for h in world.client("dental").hosts if h.kind == "workstation")
    out = service_installed(ctx, ws, "AdobeARMservice",
                            r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\armsvc.exe",
                            "NT AUTHORITY\\SYSTEM", T)
    assert_sound(out)
    f = parse_fields(out.events[0])
    assert (f["SubjectUserSid"], f["SubjectUserName"], f["SubjectDomainName"], f["SubjectLogonId"]) == (
        "S-1-5-18", f"{ws.name}$", "WORKGROUP", "0x3e7")


def test_service_installed_can_start_automatically(ctx, world, T):
    server = world.host("MFG-APP01")
    on_demand = service_installed(ctx, server, "UpdateCheckSvc", r"C:\Users\Public\Libraries\updchk.exe",
                                  "IRONVALE\\jzimmerman", T)
    automatic = service_installed(ctx, server, "UpdateCheckSvc", r"C:\Users\Public\Libraries\updchk.exe",
                                  "IRONVALE\\jzimmerman", T, start_type="2")
    assert_sound(automatic)
    assert parse_fields(on_demand.events[0])["ServiceStartType"] == "3"
    assert parse_fields(automatic.events[0])["ServiceStartType"] == "2"


def test_discovery_tools_carry_their_windows_version_info():
    for image, description, original in ((r"C:\Windows\System32\ipconfig.exe", "IP Configuration Utility",
                                          "ipconfig.exe"),
                                         (r"C:\Windows\System32\systeminfo.exe", "Displays system information",
                                          "sysinfo.exe")):
        info = image_info(image)
        assert (info["Description"], info["OriginalFileName"], info["Company"]) == (
            description, original, "Microsoft Corporation")


def test_service_process_can_carry_arguments(ctx, world):
    ws = next(h for h in world.client("dental").hosts if h.kind == "workstation")
    svchost = r"C:\Windows\System32\svchost.exe"
    launch = ctx.procs.service(ws, svchost, r"C:\Windows\system32\svchost.exe -k DcomLaunch -p")
    assert launch.command_line.endswith("-k DcomLaunch -p") and launch.image == svchost
    plain = ctx.procs.service(ws, svchost)
    assert plain.command_line == svchost and plain.pid != launch.pid
    assert ctx.procs.service(ws, svchost, r"C:\Windows\system32\svchost.exe -k DcomLaunch -p") == launch


def test_scanner_and_backup_accounts_hold_admin_rights(ctx, world, T):
    mfg = world.client("mfg")
    assert ctx.is_admin(mfg, "svc_scan") and ctx.is_admin(mfg, "svc_backup")
    assert not ctx.is_admin(mfg, "svc_print") and not ctx.is_admin(mfg, "svc_sql")
    scanner = world.host("MFG-SCAN01")
    out = network_logon(ctx, "svc_scan", "IRONVALE", world.host("MFG-FS01"), T, scanner.ip, scanner.name, "NTLM")
    assert_sound(out)
    privileges = events_by_code(out)["4672"]
    assert parse_fields(privileges[0])["SubjectUserName"] == "svc_scan"
