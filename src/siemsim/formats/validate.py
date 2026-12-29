"""Check rendered events against their format's rules, and read their fields back."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from siemsim.formats.event import Event
from siemsim.formats.schemas import AUDIT_FAILURE, AUDIT_SUCCESS, INDEX_FOR_CHANNEL, POWERSHELL, SCHEMAS

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SYSTEM_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_fields(raw: str) -> tuple[dict[str, str], dict[str, str]]:
    """(System header values, event data values) of an XmlWinEventLog event."""
    root = ET.fromstring(raw)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("no System element")
    header = {
        "EventID": system.findtext("e:EventID", "", NS),
        "Version": system.findtext("e:Version", "", NS),
        "Level": system.findtext("e:Level", "", NS),
        "Task": system.findtext("e:Task", "", NS),
        "Opcode": system.findtext("e:Opcode", "", NS),
        "Keywords": system.findtext("e:Keywords", "", NS),
        "EventRecordID": system.findtext("e:EventRecordID", "", NS),
        "Channel": system.findtext("e:Channel", "", NS),
        "Computer": system.findtext("e:Computer", "", NS),
    }
    provider = system.find("e:Provider", NS)
    header["Provider"] = provider.get("Name", "") if provider is not None else ""
    header["ProviderGuid"] = provider.get("Guid", "") if provider is not None else ""
    created = system.find("e:TimeCreated", NS)
    header["SystemTime"] = created.get("SystemTime", "") if created is not None else ""
    data: dict[str, str] = {}
    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for item in event_data:
            data[item.get("Name", "")] = item.text or ""
    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        for container in user_data:
            for item in container:
                data[_local(item.tag)] = item.text or ""
    return header, data


def parse_fields(event: Event) -> dict[str, str]:
    """The event's fields as Splunk would extract them."""
    if event.sourcetype == "XmlWinEventLog":
        header, data = _xml_fields(event.raw)
        header.pop("ProviderGuid")
        return {**header, **data}
    raise ValueError(f"unsupported sourcetype {event.sourcetype!r}")


def _validate_xml(event: Event) -> list[str]:
    try:
        header, data = _xml_fields(event.raw)
    except (ET.ParseError, ValueError) as exc:
        return [f"not a valid event document: {exc}"]
    errors: list[str] = []
    channel = header["Channel"]
    if event.source != f"XmlWinEventLog:{channel}":
        errors.append(f"source {event.source!r} does not match channel {channel!r}")
    if INDEX_FOR_CHANNEL.get(channel) != event.index:
        errors.append(f"index {event.index!r} is wrong for channel {channel!r}")
    if not header["Computer"]:
        errors.append("Computer is empty")
    if not SYSTEM_TIME.fullmatch(header["SystemTime"]):
        errors.append(f"SystemTime {header['SystemTime']!r} is not UTC with 7 fractional digits")
    if not header["EventRecordID"].isdigit() or int(header["EventRecordID"]) < 1:
        errors.append(f"EventRecordID {header['EventRecordID']!r} is not a positive number")
    schema = SCHEMAS.get((channel, int(header["EventID"]) if header["EventID"].isdigit() else -1))
    if schema is None:
        return errors + [f"unsupported event ID {header['EventID']} in {channel}"]
    if (header["Provider"], header["ProviderGuid"]) != schema.provider:
        errors.append(f"provider {header['Provider']} is wrong for event {header['EventID']}")
    for name, expected in (("Version", schema.version), ("Level", schema.level), ("Task", schema.task),
                           ("Opcode", schema.opcode)):
        if header[name] != str(expected):
            errors.append(f"{name} {header[name]!r} should be {expected}")
    keywords = schema.keywords
    if schema.keywords_follow_status:
        keywords = AUDIT_SUCCESS if data.get("Status", "").lower() in ("0x0", "0") else AUDIT_FAILURE
    if header["Keywords"] != keywords:
        errors.append(f"Keywords {header['Keywords']} should be {keywords}")
    errors += [f"missing field {n}" for n in schema.fields if n not in data]
    errors += [f"unexpected field {n}" for n in data if n not in schema.fields]
    for name, allowed in schema.rules.items():
        if name in data and data[name].lower() not in allowed:
            errors.append(f"{name} {data[name]!r} is not an allowed value")
    if channel == POWERSHELL:
        number, total = data.get("MessageNumber", ""), data.get("MessageTotal", "")
        if not (number.isdigit() and total.isdigit() and 1 <= int(number) <= int(total)):
            errors.append(f"MessageNumber {number!r} of MessageTotal {total!r} is not a valid part")
    return errors


def validate(event: Event) -> list[str]:
    """Problems with the event; an empty list means it is valid."""
    if event.sourcetype == "XmlWinEventLog":
        return _validate_xml(event)
    return [f"unsupported sourcetype {event.sourcetype!r}"]
