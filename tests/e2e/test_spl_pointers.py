"""A key event's search finds exactly the event it points at, among everything else in Splunk."""
from datetime import datetime, timedelta, timezone
from random import Random

import pytest

from siemsim.actions.cloud import cloud_signin, m365_operation
from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.actions.network import outbound_session, vpn_login, web_filter_hit
from siemsim.actions.process import process_start
from siemsim.engine.spl import spl_for
from siemsim.formats.records import RecordCounter
from siemsim.world.addresses import external_ip, geolocate
from tests.e2e.conftest import wait_count


@pytest.mark.splunk
def test_each_pointer_finds_its_event(hec, search, world, tz):
    at = datetime.now(timezone.utc) - timedelta(minutes=1)
    ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(at.timestamp()))
    client = world.client("mfg")
    person = next(p for p in client.people if p.workstation and world.host(p.workstation).logs_endpoint)
    ws = world.host(person.workstation)
    ip = external_ip(Random(at.timestamp()), country="US")
    country, city = geolocate(ip)
    parent = ctx.procs.session_root(ws, ctx.windows_user(person), ctx.local_day(at))
    groups = [process_start(ctx, ws, parent, r"C:\Windows\System32\whoami.exe", "whoami.exe", at)[0],
              outbound_session(ctx, ws, ip, 443, at, ends=at + timedelta(seconds=20)),
              vpn_login(ctx, client, person.sam, ip, country, at, True),
              web_filter_hit(ctx, ws, "http://cards.example.net/", "Gambling", at),
              cloud_signin(ctx, person, at, ip, country, city),
              m365_operation(ctx, person, at, "FileAccessed", "SharePoint", ip)]
    events = [e for g in groups for e in g.events]
    assert {"XmlWinEventLog", "fortigate_traffic", "fortigate_event", "fortigate_utm", "azure:monitor:aad",
            "o365:management:activity"} <= {e.sourcetype for e in events}
    hec.send(events)
    earliest, latest = int(at.timestamp()) - 120, int(at.timestamp()) + 120
    for event in events:
        assert wait_count(search, spl_for(event), 1, earliest=earliest, latest=latest) == 1, spl_for(event)
