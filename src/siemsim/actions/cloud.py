"""Cloud activity: Entra ID sign-ins and Microsoft 365 audit records."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Mapping

from siemsim.actions.context import ActionContext, group
from siemsim.formats.entra import Signin, render_signin
from siemsim.formats.event import EventGroup
from siemsim.formats.o365 import render_audit
from siemsim.formats.schemas import AUDIT_OPERATIONS, ENTRA_ERRORS
from siemsim.world.addresses import geolocate
from siemsim.world.model import Client, Person

EDGE_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")
WRONG_PASSWORD = 50126
BLOCKED_BY_POLICY = 53003
DESKTOP_CLIENTS = ("Microsoft Outlook", "Microsoft Office", "Teams/")


def client_app_for(user_agent: str) -> str:
    """What Entra records as clientAppUsed for a user agent."""
    if any(token in user_agent for token in DESKTOP_CLIENTS):
        return "Mobile Apps and Desktop clients"
    return "Browser" if user_agent.startswith("Mozilla/") else "Other clients"


def _uuid(ctx: ActionContext) -> str:
    return str(uuid.UUID(int=ctx.rng.getrandbits(128), version=4))


def cloud_signin(ctx: ActionContext, person: Person, at: datetime, ip: str, country: str, city: str, *,
                 app: str = "Office 365 Exchange Online", success: bool = True, error_code: int = 0,
                 mfa: str | None = None, interactive: bool = True, user_agent: str | None = None,
                 client_app: str | None = None) -> EventGroup:
    """An Entra ID sign-in. A failure defaults to a wrong password (50126); `mfa` names the second factor used."""
    if geolocate(ip) != (country, city):
        raise ValueError(f"{ip} is in {geolocate(ip)}, not {(country, city)}")
    if success and error_code:
        raise ValueError(f"a successful sign-in has error code 0, not {error_code}")
    code = 0 if success else error_code or WRONG_PASSWORD
    if code not in ENTRA_ERRORS:
        raise ValueError(f"unknown sign-in error code {code}")
    user_agent = user_agent or EDGE_USER_AGENT
    ca_status = "failure" if code == BLOCKED_BY_POLICY else "success" if mfa and success else "notApplied"
    signin = Signin(person.upn, person.display_name, ctx.object_id(person), ip, country, city, app,
                    client_app or client_app_for(user_agent), code, ENTRA_ERRORS[code], mfa, ca_status, interactive,
                    user_agent, _uuid(ctx), _uuid(ctx))
    return group([render_signin(ctx.times(at, 1)[0], ctx.world.client(person.client), signin)])


def m365_operation(ctx: ActionContext, person: Person, at: datetime, operation: str, workload: str, client_ip: str,
                   extra: Mapping[str, Any] | None = None, *, tenant: Client | None = None) -> EventGroup:
    """A Microsoft 365 audit record of `operation` by the person; `extra` adds the operation's own fields. The
    record lands in the person's own tenant unless `tenant` names another, as when an MSP technician
    administers a client's tenant."""
    known = AUDIT_OPERATIONS.get(operation)
    if known is None:
        raise ValueError(f"unknown audit operation {operation!r}")
    if workload not in known.workloads:
        raise ValueError(f"{operation} is not a {workload} operation")
    return group([render_audit(ctx.times(at, 1)[0], tenant or ctx.world.client(person.client), operation, workload,
                               person.upn, client_ip, known.record_type, extra)])
