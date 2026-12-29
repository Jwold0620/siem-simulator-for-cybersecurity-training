"""Check rendered events against their format's rules, and read their fields back."""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from siemsim.formats.event import IDX_CLOUD, IDX_FW, Event
from siemsim.formats.fortigate import COUNTRY_NAMES, RESERVED, country_for_ip
from siemsim.formats.schemas import (APP_IDS, AUDIT_FAILURE, AUDIT_OPERATIONS, AUDIT_REQUIRED, AUDIT_SUCCESS,
                                     CA_STATUSES, CLIENT_APPS, ENTRA_ERRORS, FORTIGATE_BARE_FIELDS,
                                     FORTIGATE_COUNTRY_FIELDS, FORTIGATE_HEADER, FORTIGATE_INT_FIELDS,
                                     FORTIGATE_IP_FIELDS, FORTIGATE_SOURCETYPES, INDEX_FOR_CHANNEL, POWERSHELL, SCHEMAS,
                                     SIGNIN_CATEGORIES, SIGNIN_PROPERTIES, fortigate_log)
from siemsim.world.addresses import geolocate

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SYSTEM_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z")
FORTIGATE_PAIR = re.compile(r'([\w-]+)=("(?:[^"\\]|\\.)*"|[^\s"]+)')
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BRACED_GUID = re.compile(r"\{" + GUID.pattern + r"\}")
AUDIT_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
FORTIGATE_COUNTRIES = frozenset(COUNTRY_NAMES.values()) | {RESERVED}
JSON_SOURCETYPES = ("azure:monitor:aad", "o365:management:activity")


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


def _fortigate_pairs(raw: str) -> list[tuple[str, str, bool]]:
    """(name, value, was quoted) for each pair of a FortiGate line, in order."""
    pairs: list[tuple[str, str, bool]] = []
    position = 0
    while position < len(raw):
        match = FORTIGATE_PAIR.match(raw, position)
        if match is None:
            raise ValueError(f"cannot read a key=value pair at offset {position}")
        value = match.group(2)
        quoted = value.startswith('"')
        pairs.append((match.group(1), re.sub(r"\\(.)", r"\1", value[1:-1]) if quoted else value, quoted))
        position = match.end()
        if position < len(raw):
            if raw[position] != " " or position + 1 == len(raw):
                raise ValueError(f"expected one space between pairs at offset {position}")
            position += 1
    return pairs


def _flatten(value: Any, name: str, out: dict[str, Any]) -> None:
    """Splunk's JSON field names: nested keys joined with dots, arrays marked {} and kept as lists."""
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten(item, f"{name}.{key}" if name else key, out)
    elif isinstance(value, list):
        for item in value:
            _flatten(item, name + "{}", out)
    else:
        text = json.dumps(value) if isinstance(value, bool) or value is None else str(value)
        if "{}" in name:
            out.setdefault(name, []).append(text)
        else:
            out[name] = text


def parse_fields(event: Event) -> dict[str, Any]:
    """The event's fields as Splunk would extract them. JSON arrays give lists of values."""
    if event.sourcetype == "XmlWinEventLog":
        header, data = _xml_fields(event.raw)
        header.pop("ProviderGuid")
        return {**header, **data}
    if event.sourcetype in FORTIGATE_SOURCETYPES.values():
        return {name: value for name, value, _ in _fortigate_pairs(event.raw)}
    if event.sourcetype in JSON_SOURCETYPES:
        out: dict[str, Any] = {}
        _flatten(json.loads(event.raw), "", out)
        return out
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
    errors += [f"{name} is not a braced GUID" for name, value in data.items()
               if name.lower().endswith("guid") and not BRACED_GUID.fullmatch(value)]
    if channel == POWERSHELL:
        number, total = data.get("MessageNumber", ""), data.get("MessageTotal", "")
        if not (number.isdigit() and total.isdigit() and 1 <= int(number) <= int(total)):
            errors.append(f"MessageNumber {number!r} of MessageTotal {total!r} is not a valid part")
    return errors


def _validate_fortigate(event: Event) -> list[str]:
    if "\n" in event.raw or event.raw != event.raw.strip():
        return ["a FortiGate log is one line with no surrounding spaces"]
    try:
        pairs = _fortigate_pairs(event.raw)
    except ValueError as exc:
        return [f"not a FortiGate log line: {exc}"]
    names = [name for name, _, _ in pairs]
    fields = {name: value for name, value, _ in pairs}
    errors = [f"field {n} appears twice" for n in sorted({n for n in names if names.count(n) > 1})]
    if tuple(names[:len(FORTIGATE_HEADER)]) != FORTIGATE_HEADER:
        errors.append("the line must start with " + " ".join(f"{n}=" for n in FORTIGATE_HEADER))
    for name, value, quoted in pairs:
        if name in FORTIGATE_INT_FIELDS:
            if quoted or not value.isdigit():
                errors.append(f"{name} should be a bare integer, not {value!r}")
        elif name in FORTIGATE_BARE_FIELDS:
            if quoted:
                errors.append(f"{name} should not be quoted")
        elif not quoted:
            errors.append(f"{name} should be a quoted string")
    kind = fields.get("type", "")
    if FORTIGATE_SOURCETYPES.get(kind) != event.sourcetype:
        errors.append(f"sourcetype {event.sourcetype} does not match type {kind!r}")
    if (event.index, event.source) != (IDX_FW, "udp:514"):
        errors.append(f"FortiGate logs belong in index {IDX_FW} from source udp:514")
    if fields.get("devname") != event.host:
        errors.append(f"host {event.host!r} is not the devname {fields.get('devname')!r}")
    if not re.fullmatch(r"\d{4}-\d\d-\d\d", fields.get("date", "")) or not re.fullmatch(
            r"\d\d:\d\d:\d\d", fields.get("time", "")):
        errors.append("date and time must read YYYY-MM-DD and HH:MM:SS")
    if not re.fullmatch(r"[+-]\d{4}", fields.get("tz", "")):
        errors.append(f"tz {fields.get('tz')!r} is not an offset such as -0600")
    for name in FORTIGATE_IP_FIELDS & fields.keys():
        try:
            ipaddress.ip_address(fields[name])
        except ValueError:
            errors.append(f"{name} {fields[name]!r} is not an IP address")
            fields.pop(name)
    log = fortigate_log(kind, fields.get("subtype", ""), fields.get("action", ""))
    if log is None:
        return errors + [f"unsupported FortiGate log {kind}/{fields.get('subtype')}/{fields.get('action')}"]
    if (fields.get("logid"), fields.get("level")) != (log.logid, log.level):
        errors.append(f"logid and level should be {log.logid} and {log.level}")
    errors += [f"missing field {n}" for n in log.required if n not in fields]
    for name, allowed in log.rules.items():
        if name in fields and fields[name] not in allowed:
            errors.append(f"{name} {fields[name]!r} is not an allowed value")
    for ip_field, country_field in FORTIGATE_COUNTRY_FIELDS:
        if country_field not in fields:
            continue
        if fields[country_field] not in FORTIGATE_COUNTRIES:
            errors.append(f"{country_field} {fields[country_field]!r} is not a FortiGate country name")
        elif ip_field in fields:
            try:
                expected = country_for_ip(fields[ip_field])
            except ValueError as exc:
                errors.append(f"{country_field}: {exc}")
                continue
            if fields[country_field] != expected:
                errors.append(f"{country_field} {fields[country_field]!r} disagrees with {ip_field}, which is in {expected}")
    return errors


def _json_record(event: Event) -> tuple[dict[str, Any] | None, list[str]]:
    try:
        record = json.loads(event.raw)
    except json.JSONDecodeError as exc:
        return None, [f"not valid JSON: {exc}"]
    if not isinstance(record, dict):
        return None, ["the record must be a JSON object"]
    return record, []


def _validate_signin(event: Event) -> list[str]:
    record, errors = _json_record(event)
    if record is None:
        return errors
    if (event.index, event.source) != (IDX_CLOUD, "azure_eventhub"):
        errors.append(f"sign-ins belong in index {IDX_CLOUD} from source azure_eventhub")
    if record.get("operationName") != "Sign-in activity":
        errors.append(f"operationName {record.get('operationName')!r} should be 'Sign-in activity'")
    if not SYSTEM_TIME.fullmatch(str(record.get("time", ""))):
        errors.append(f"time {record.get('time')!r} is not UTC with 7 fractional digits")
    if not GUID.fullmatch(str(record.get("tenantId", ""))):
        errors.append("tenantId is not a GUID")
    props = record.get("properties")
    if not isinstance(props, dict):
        return errors + ["properties is missing"]
    errors += [f"missing property {n}" for n in SIGNIN_PROPERTIES if n not in props]
    interactive = props.get("isInteractive")
    if not isinstance(interactive, bool) or record.get("category") != SIGNIN_CATEGORIES[interactive]:
        errors.append(f"category {record.get('category')!r} does not match isInteractive {interactive!r}")
    status = props.get("status") if isinstance(props.get("status"), dict) else {}
    code, reason = status.get("errorCode"), status.get("failureReason")
    if not isinstance(code, int) or code not in ENTRA_ERRORS:
        errors.append(f"errorCode {code!r} is not a known sign-in error code")
    elif code and not reason:
        errors.append(f"errorCode {code} needs a failureReason")
    elif not code and reason:
        errors.append("a successful sign-in has no failureReason")
    if record.get("resultType") != str(code):
        errors.append(f"resultType {record.get('resultType')!r} does not match errorCode {code!r}")
    if props.get("conditionalAccessStatus") not in CA_STATUSES:
        errors.append(f"conditionalAccessStatus {props.get('conditionalAccessStatus')!r} is not an allowed value")
    if props.get("clientAppUsed") not in CLIENT_APPS:
        errors.append(f"clientAppUsed {props.get('clientAppUsed')!r} is not an allowed value")
    app = props.get("appDisplayName")
    if app not in APP_IDS or props.get("appId") != APP_IDS[app]:
        errors.append(f"appDisplayName {app!r} and appId {props.get('appId')!r} are not a known application")
    if not props.get("authenticationDetails"):
        errors.append("authenticationDetails is empty")
    location = props.get("location") if isinstance(props.get("location"), dict) else {}
    ip = str(props.get("ipAddress", ""))
    located = geolocate(ip) if ip else None
    if located is None:
        errors.append(f"ipAddress {ip!r} has no known location")
    elif (location.get("countryOrRegion"), location.get("city")) != located:
        errors.append(f"location {location!r} disagrees with ipAddress {ip}, which is in {located}")
    if record.get("callerIpAddress") != ip:
        errors.append("callerIpAddress does not match ipAddress")
    return errors


def _validate_audit(event: Event) -> list[str]:
    record, errors = _json_record(event)
    if record is None:
        return errors
    if (event.index, event.source) != (IDX_CLOUD, "o365_management_activity"):
        errors.append(f"audit records belong in index {IDX_CLOUD} from source o365_management_activity")
    errors += [f"missing field {n}" for n in AUDIT_REQUIRED if n not in record]
    operation = AUDIT_OPERATIONS.get(record.get("Operation"))
    if operation is None:
        errors.append(f"unsupported operation {record.get('Operation')!r}")
    else:
        if record.get("RecordType") != operation.record_type:
            errors.append(f"RecordType {record.get('RecordType')!r} should be {operation.record_type} for "
                          f"{record['Operation']}")
        if record.get("Workload") not in operation.workloads:
            errors.append(f"Workload {record.get('Workload')!r} does not run {record['Operation']}")
    for name in ("Id", "OrganizationId"):
        if not GUID.fullmatch(str(record.get(name, ""))):
            errors.append(f"{name} is not a GUID")
    if not AUDIT_TIME.fullmatch(str(record.get("CreationTime", ""))):
        errors.append(f"CreationTime {record.get('CreationTime')!r} should read YYYY-MM-DDTHH:MM:SS")
    if not isinstance(record.get("UserType"), int) or isinstance(record.get("UserType"), bool):
        errors.append("UserType must be a number")
    return errors


VALIDATORS = {"XmlWinEventLog": _validate_xml, "azure:monitor:aad": _validate_signin,
              "o365:management:activity": _validate_audit,
              **{sourcetype: _validate_fortigate for sourcetype in FORTIGATE_SOURCETYPES.values()}}


def validate(event: Event) -> list[str]:
    """Problems with the event; an empty list means it is valid."""
    check = VALIDATORS.get(event.sourcetype)
    return check(event) if check else [f"unsupported sourcetype {event.sourcetype!r}"]
