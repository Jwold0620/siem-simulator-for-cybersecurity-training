"""The search that finds exactly one event in Splunk: key events and debrief links point at events with it."""
from __future__ import annotations

from siemsim.formats.event import Event
from siemsim.formats.schemas import FORTIGATE_SOURCETYPES
from siemsim.formats.validate import parse_fields

ENTRA = "azure:monitor:aad"
AUDIT = "o365:management:activity"


def spl_for(event: Event) -> str:
    """Windows events by host, channel and record number; FortiGate traffic by session, its other logs by their
    nanosecond eventtime; Entra sign-ins and Microsoft 365 audit records by their IDs."""
    fields = parse_fields(event)  # refuses sourcetypes the simulator doesn't write
    if event.sourcetype == "XmlWinEventLog":
        return (f'index={event.index} host="{event.host}" source="{event.source}" '
                f'EventRecordID={fields["EventRecordID"]}')
    if event.sourcetype == FORTIGATE_SOURCETYPES["traffic"]:
        return f'index={event.index} sourcetype={event.sourcetype} host="{event.host}" sessionid={fields["sessionid"]}'
    if event.sourcetype in FORTIGATE_SOURCETYPES.values():
        return f'index={event.index} sourcetype={event.sourcetype} host="{event.host}" eventtime={fields["eventtime"]}'
    if event.sourcetype == ENTRA:
        return f'index={event.index} sourcetype="{ENTRA}" "properties.id"="{fields["properties.id"]}"'
    if event.sourcetype == AUDIT:
        return f'index={event.index} sourcetype="{AUDIT}" Id="{fields["Id"]}"'
    raise ValueError(f"no search finds a {event.sourcetype!r} event")
