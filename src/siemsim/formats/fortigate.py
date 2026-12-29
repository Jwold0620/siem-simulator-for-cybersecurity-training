"""Render FortiGate syslog lines: key=value pairs, quoted strings, bare numbers and addresses."""
from __future__ import annotations

import ipaddress
import zlib
from collections.abc import Mapping
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from siemsim.formats.event import IDX_FW, Event
from siemsim.formats.schemas import (FORTIGATE_BARE_FIELDS, FORTIGATE_COUNTRY_FIELDS, FORTIGATE_SOURCETYPES,
                                     fortigate_log)
from siemsim.world.addresses import geolocate
from siemsim.world.model import Client

# FortiGate's own country names (from its geography database), which differ from Splunk's iplocation
# names in places: "Russian Federation" here, "Russia" there.
COUNTRY_NAMES = {
    "US": "United States", "CA": "Canada", "MX": "Mexico", "GB": "United Kingdom", "DE": "Germany", "FR": "France",
    "NL": "Netherlands", "RU": "Russian Federation", "CN": "China", "IN": "India", "BR": "Brazil", "NG": "Nigeria",
    "VN": "Vietnam", "AU": "Australia", "CH": "Switzerland",
}
RESERVED = "Reserved"
FIREWALL_MODELS = {"mfg": "FG200F", "law": "FGT60F", "nonprofit": "FGT40F", "dental": "FGT40F"}


def country_name(code: str) -> str:
    try:
        return COUNTRY_NAMES[code]
    except KeyError:
        raise ValueError(f"no FortiGate country name for {code!r}") from None


def country_for_ip(ip: str) -> str:
    """The country FortiGate shows for an address: "Reserved" for private and other non-public ranges."""
    if not ipaddress.ip_address(ip).is_global:
        return RESERVED
    located = geolocate(ip)
    if located is None:
        raise ValueError(f"no location for {ip}")
    return country_name(located[0])


def device_id(client: Client) -> str:
    """The firewall's serial number, stable for each client."""
    h = zlib.crc32(client.key.encode())
    return f"{FIREWALL_MODELS.get(client.key, 'FGT60F')}TK{21 + h % 4}{h // 7 % 1_000_000:06d}"


def _value(name: str, value: str | int) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise TypeError(f"{name} must be a string or an integer, not {type(value).__name__}")
    if isinstance(value, int) or name in FORTIGATE_BARE_FIELDS:
        return str(value)
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _with_countries(kind: str, body: dict[str, str | int]) -> dict[str, str | int]:
    """Countries as names: codes the caller gave are translated, and traffic and utm logs get the rest from
    their addresses, placed before sessionid as FortiOS places them."""
    for ip_field, country_field in FORTIGATE_COUNTRY_FIELDS:
        if country_field in body:
            body[country_field] = country_name(str(body[country_field]))
    if kind == "event":
        return body
    derived = {c: country_for_ip(str(body[ip])) for ip, c in FORTIGATE_COUNTRY_FIELDS if ip in body and c not in body}
    if not derived:
        return body
    names = list(body)
    at = names.index("sessionid") if "sessionid" in names else len(names)
    items = list(body.items())
    return dict(items[:at] + list(derived.items()) + items[at:])


def render_fortigate(time: datetime, client: Client, tz: ZoneInfo, kind: str,
                     fields: Mapping[str, str | int]) -> Event:
    """One FortiGate log line. `fields` holds `subtype` and the body; country fields take alpha-2 codes."""
    if kind not in FORTIGATE_SOURCETYPES:
        raise ValueError(f"unknown FortiGate log type {kind!r}")
    body = dict(fields)
    subtype = str(body.pop("subtype"))
    log = fortigate_log(kind, subtype, str(body.get("action", "")))
    if log is None:
        raise ValueError(f"unsupported FortiGate log {kind}/{subtype}/{body.get('action')}")
    body = _with_countries(kind, {**{k: v for k, v in log.defaults.items() if k not in body}, **body})
    utc = time.astimezone(timezone.utc)
    local = time.astimezone(tz)
    seconds = int((utc - datetime(1970, 1, 1, tzinfo=timezone.utc)).total_seconds())
    jitter = zlib.crc32(repr(sorted(body.items(), key=str)).encode()) % 1000
    header = {"date": local.strftime("%Y-%m-%d"), "time": local.strftime("%H:%M:%S"), "devname": client.firewall,
              "devid": device_id(client), "eventtime": seconds * 10**9 + utc.microsecond * 1000 + jitter,
              "tz": local.strftime("%z"), "logid": log.logid, "type": kind, "subtype": subtype, "level": log.level,
              "vd": "root"}
    raw = " ".join(f"{name}={_value(name, value)}" for name, value in {**header, **body}.items())
    return Event(time=time, index=IDX_FW, sourcetype=FORTIGATE_SOURCETYPES[kind], source="udp:514",
                 host=client.firewall, client=client.key, raw=raw)
