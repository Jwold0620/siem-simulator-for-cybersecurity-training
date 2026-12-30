import json
import re
from dataclasses import replace
from random import Random

import pytest

from siemsim.actions.cloud import cloud_signin, m365_operation
from siemsim.actions.network import outbound_session, vpn_login, web_filter_hit
from siemsim.actions.process import process_start
from siemsim.engine.spl import spl_for
from siemsim.world.addresses import external_ip, geolocate


def one(group, sourcetype):
    (event,) = [e for e in group.events if e.sourcetype == sourcetype]
    return event


def test_spl_for_each_source(world, T, ctx):
    client = world.client("mfg")
    person = next(p for p in client.people if p.workstation and world.host(p.workstation).logs_endpoint)
    ws = world.host(person.workstation)
    ip = external_ip(Random(1), country="US")
    country, city = geolocate(ip)

    parent = ctx.procs.session_root(ws, ctx.windows_user(person), ctx.local_day(T))
    security, sysmon = process_start(ctx, ws, parent, r"C:\Windows\System32\whoami.exe", "whoami.exe", T)[0].events
    record = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
    assert spl_for(security) == (f'index=wineventlog host="{ws.name}" source="XmlWinEventLog:Security" '
                                 f'EventRecordID={record.search(security.raw).group(1)}')
    assert spl_for(sysmon) == (f'index=sysmon host="{ws.name}" '
                               f'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" '
                               f'EventRecordID={record.search(sysmon.raw).group(1)}')

    traffic = one(outbound_session(ctx, ws, ip, 443, T), "fortigate_traffic")
    session = re.search(r"\bsessionid=(\d+)", traffic.raw).group(1)
    assert spl_for(traffic) == f'index=firewall sourcetype=fortigate_traffic host="MFG-FW01" sessionid={session}'

    for event in (one(vpn_login(ctx, client, person.sam, ip, country, T, True), "fortigate_event"),
                  one(web_filter_hit(ctx, ws, "http://cards.example.net/", "Gambling", T), "fortigate_utm")):
        eventtime = re.search(r"\beventtime=(\d+)", event.raw).group(1)
        assert spl_for(event) == f'index=firewall sourcetype={event.sourcetype} host="MFG-FW01" eventtime={eventtime}'

    signin = one(cloud_signin(ctx, person, T, ip, country, city), "azure:monitor:aad")
    signin_id = json.loads(signin.raw)["properties"]["id"]
    assert spl_for(signin) == f'index=o365 sourcetype="azure:monitor:aad" "properties.id"="{signin_id}"'

    audit = one(m365_operation(ctx, person, T, "FileAccessed", "SharePoint", ip), "o365:management:activity")
    assert spl_for(audit) == f'index=o365 sourcetype="o365:management:activity" Id="{json.loads(audit.raw)["Id"]}"'


def test_spl_for_rejects_unknown_sourcetype(world, T, ctx):
    person = next(p for p in world.client("mfg").people if p.workstation)
    event = cloud_signin(ctx, person, T, "20.190.156.42", *geolocate("20.190.156.42")).events[0]
    with pytest.raises(ValueError, match="syslog"):
        spl_for(replace(event, sourcetype="syslog"))
