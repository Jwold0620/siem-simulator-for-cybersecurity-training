"""Render Microsoft 365 unified audit log records (the Office 365 Management Activity API shape)."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from siemsim.formats.event import IDX_CLOUD, Event
from siemsim.formats.schemas import AUDIT_OPERATIONS
from siemsim.world.model import Client


def user_key(user_id: str, workload: str) -> str:
    """The account's Passport unique ID, written the way each workload writes it."""
    puid = "1003" + hashlib.sha1(user_id.lower().encode()).hexdigest()[:12].upper()
    return f"i:0h.f|membership|{puid.lower()}@live.com" if workload in ("SharePoint", "OneDrive") else puid


def render_audit(time: datetime, client: Client, operation: str, workload: str, user_id: str, client_ip: str,
                 record_type: int, extra: Mapping[str, Any] | None = None) -> Event:
    """One audit record; `extra` adds the operation's own fields and may override the common ones."""
    known = AUDIT_OPERATIONS.get(operation)
    record: dict[str, Any] = {
        "CreationTime": time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"), "Id": "", "Operation": operation,
        "OrganizationId": client.tenant_id, "RecordType": record_type,
        "ResultStatus": known.result_status if known else "Succeeded", "UserKey": user_key(user_id, workload),
        "UserType": 0, "Version": 1, "Workload": workload, "ClientIP": client_ip, "UserId": user_id,
    }
    record.update(extra or {})
    if not record["Id"]:
        digest = hashlib.sha1(json.dumps(record, sort_keys=True, default=str).encode()).digest()
        record["Id"] = str(uuid.UUID(bytes=digest[:16], version=4))
    return Event(time=time, index=IDX_CLOUD, sourcetype="o365:management:activity", source="o365_management_activity",
                 host=client.domain, client=client.key, raw=json.dumps(record, separators=(",", ":")))
