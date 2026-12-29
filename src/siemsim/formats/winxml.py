"""Render Windows events the way Splunk stores XmlWinEventLog data: one <Event> XML document per event."""
from __future__ import annotations

import hashlib
import uuid
import zlib
from collections.abc import Mapping
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from siemsim.formats.event import IDX_SYSMON, IDX_WIN, Event
from siemsim.formats.schemas import (AUDIT_FAILURE, AUDIT_SUCCESS, AUDITING, POWERSHELL, POWERSHELL_SCHEMAS,
                                     SECURITY, SECURITY_SCHEMAS, SYSMON, SYSMON_SCHEMAS, Schema)
from siemsim.world.model import Host

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
EVENTLOG_NAMESPACE = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"
LOGON_TASK = 12544


def _stable(text: str) -> int:
    return zlib.crc32(text.encode("utf-8"))


def _pid(seed: str, low: int, span: int) -> int:
    """A Windows-looking process or thread ID (a multiple of 4) that stays the same for `seed`."""
    return low + (_stable(seed) % span) * 4


def system_time(time: datetime, record_id: int) -> str:
    """UTC with 7 fractional digits, like Windows' 100-nanosecond timestamps."""
    t = time.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond * 10 + record_id % 10:07d}Z"


def sysmon_time(time: datetime) -> str:
    t = time.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}"


def _keywords(schema: Schema, data: Mapping[str, str]) -> str:
    if schema.keywords_follow_status:
        return AUDIT_SUCCESS if data.get("Status", "0x0").lower() in ("0x0", "0") else AUDIT_FAILURE
    return schema.keywords


def _ordered(schema: Schema | None, data: Mapping[str, str]) -> list[tuple[str, str]]:
    merged = {**(schema.defaults if schema else {}), **data}
    names = [n for n in (schema.fields if schema else ()) if n in merged]
    names += [n for n in data if n not in names]
    return [(n, merged[n]) for n in names]


def _document(time: datetime, host: Host, event_id: int, record_id: int, channel: str, schema: Schema | None,
              data: Mapping[str, str], *, process_id: int, thread_id: int, user_sid: str | None) -> str:
    provider, guid = schema.provider if schema else AUDITING
    version, level, task, opcode = (schema.version, schema.level, schema.task, schema.opcode) if schema else (0, 0, 0, 0)
    keywords = _keywords(schema, data) if schema else AUDIT_SUCCESS
    if task == LOGON_TASK:
        activity = uuid.UUID(bytes=hashlib.sha1(f"{host.name}:{record_id}".encode()).digest()[:16])
        correlation = f"<Correlation ActivityID='{{{activity}}}'/>"
    else:
        correlation = "<Correlation/>"
    security = f"<Security UserID='{user_sid}'/>" if user_sid else "<Security/>"
    fields = _ordered(schema, data)
    if schema and schema.user_data:
        body = (f"<UserData><{schema.user_data} xmlns='{EVENTLOG_NAMESPACE}'>"
                + "".join(f"<{n}>{escape(v)}</{n}>" for n, v in fields)
                + f"</{schema.user_data}></UserData>")
    else:
        body = "<EventData>" + "".join(f"<Data Name='{n}'>{escape(v)}</Data>" for n, v in fields) + "</EventData>"
    return (f"<Event xmlns='{NAMESPACE}'><System><Provider Name='{provider}' Guid='{guid}'/>"
            f"<EventID>{event_id}</EventID><Version>{version}</Version><Level>{level}</Level>"
            f"<Task>{task}</Task><Opcode>{opcode}</Opcode><Keywords>{keywords}</Keywords>"
            f"<TimeCreated SystemTime='{system_time(time, record_id)}'/><EventRecordID>{record_id}</EventRecordID>"
            f"{correlation}<Execution ProcessID='{process_id}' ThreadID='{thread_id}'/>"
            f"<Channel>{channel}</Channel><Computer>{escape(host.fqdn)}</Computer>{security}</System>"
            f"{body}</Event>")


def _event(time: datetime, host: Host, index: str, channel: str, raw: str) -> Event:
    return Event(time=time, index=index, sourcetype="XmlWinEventLog", source=f"XmlWinEventLog:{channel}",
                 host=host.name, client=host.client, raw=raw)


def render_security(time: datetime, host: Host, event_id: int, record_id: int, data: Mapping[str, str]) -> Event:
    """A Security log event; fields the schema gives defaults for may be left out of `data`."""
    raw = _document(time, host, event_id, record_id, SECURITY, SECURITY_SCHEMAS.get(event_id), data,
                    process_id=_pid(f"lsass:{host.name}", 560, 120),
                    thread_id=_pid(f"{host.name}:{record_id}", 600, 4000), user_sid=None)
    return _event(time, host, IDX_WIN, SECURITY, raw)


def render_sysmon(time: datetime, host: Host, event_id: int, record_id: int, data: Mapping[str, str]) -> Event:
    """A Sysmon event; UtcTime (and CreationUtcTime for event 11) default to the event time."""
    stamp = sysmon_time(time)
    defaults = {"UtcTime": stamp, **({"CreationUtcTime": stamp} if event_id == 11 else {})}
    raw = _document(time, host, event_id, record_id, SYSMON, SYSMON_SCHEMAS.get(event_id), {**defaults, **data},
                    process_id=_pid(f"sysmon:{host.name}", 2000, 1500),
                    thread_id=_pid(f"{host.name}:sysmon:{record_id}", 2000, 4000), user_sid="S-1-5-18")
    return _event(time, host, IDX_SYSMON, SYSMON, raw)


def render_powershell(time: datetime, host: Host, record_id: int, script_text: str, script_block_id: str,
                      message_number: int = 1, message_total: int = 1, path: str = "", *,
                      user_sid: str = "S-1-5-18") -> Event:
    """A PowerShell script block logging event (4104), run as `user_sid` (SYSTEM unless given)."""
    data = {"MessageNumber": str(message_number), "MessageTotal": str(message_total),
            "ScriptBlockText": script_text, "ScriptBlockId": script_block_id, "Path": path}
    raw = _document(time, host, 4104, record_id, POWERSHELL, POWERSHELL_SCHEMAS[4104], data,
                    process_id=_pid(f"powershell:{host.name}:{script_block_id}", 1200, 6000),
                    thread_id=_pid(f"{host.name}:ps:{record_id}", 1200, 4000), user_sid=user_sid)
    return _event(time, host, IDX_WIN, POWERSHELL, raw)
