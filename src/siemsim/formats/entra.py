"""Render Entra ID sign-in records in the shape Azure Monitor diagnostic settings export them."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from siemsim.formats.event import IDX_CLOUD, Event
from siemsim.formats.schemas import APP_IDS, PASSWORD_REJECTED, SIGNIN_CATEGORIES, TOKEN_REJECTED
from siemsim.world.model import Client

MFA_DENIED = 500121
MFA_REQUIRED = frozenset({50074, 50076, MFA_DENIED})
_OPERATING_SYSTEMS = (("Windows NT", "Windows10"), ("iPhone", "Ios"), ("iPad", "Ios"), ("Android", "Android"),
                      ("Mac OS X", "MacOs"))
_BROWSERS = (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Version/", "Safari"))


@dataclass(frozen=True)
class Signin:
    upn: str
    display_name: str
    user_id: str
    ip: str
    country: str
    city: str
    app: str
    client_app: str
    error_code: int
    failure_reason: str
    mfa_detail: str | None
    ca_status: str
    interactive: bool
    user_agent: str
    signin_id: str
    correlation_id: str


def _device(user_agent: str) -> dict[str, str]:
    system = next((name for token, name in _OPERATING_SYSTEMS if token in user_agent), "")
    browser = ""
    for token, name in _BROWSERS:
        match = re.search(re.escape(token) + r"(\d+)", user_agent)
        if match:
            browser = f"{name} {match.group(1)}.0.0"
            break
    return {"deviceId": "", "operatingSystem": system, "browser": browser}


def _steps(stamp: str, s: Signin, synced: bool) -> list[dict[str, object]]:
    """Entra's authentication steps; accounts synced from on-site AD are checked against the synced hash."""
    if s.error_code in TOKEN_REJECTED:
        return [{"authenticationStepDateTime": stamp, "authenticationMethod": "Previously satisfied", "succeeded": False,
                 "authenticationStepResultDetail": s.failure_reason, "authenticationStepRequirement": "Primary authentication",
                 "StatusSequence": 0, "RequestSequence": 0}]
    password_ok = s.error_code not in PASSWORD_REJECTED
    steps: list[dict[str, object]] = [{
        "authenticationStepDateTime": stamp, "authenticationMethod": "Password",
        "authenticationMethodDetail": "Password Hash Sync" if synced else "Password in the cloud", "succeeded": password_ok,
        "authenticationStepResultDetail": "Correct password" if password_ok else s.failure_reason,
        "authenticationStepRequirement": "Primary authentication", "StatusSequence": 0, "RequestSequence": 0}]
    if s.mfa_detail and password_ok:
        detail = {0: "MFA successfully completed", MFA_DENIED: "MFA denied; user declined the authentication"}
        steps.append({
            "authenticationStepDateTime": stamp, "authenticationMethod": s.mfa_detail, "succeeded": s.error_code == 0,
            "authenticationStepResultDetail": detail.get(s.error_code, s.failure_reason),
            "authenticationStepRequirement": "Primary authentication", "StatusSequence": 0, "RequestSequence": 1})
    return steps


def render_signin(time: datetime, client: Client, signin: Signin) -> Event:
    s = signin
    if s.app not in APP_IDS:
        raise ValueError(f"unknown application {s.app!r}")
    t = time.astimezone(timezone.utc)
    digits = f"{t:%Y-%m-%dT%H:%M:%S}.{t.microsecond:06d}0"
    status: dict[str, object] = {"errorCode": s.error_code}
    if s.error_code or s.failure_reason:
        status["failureReason"] = s.failure_reason
    properties: dict[str, object] = {
        "id": s.signin_id, "createdDateTime": digits + "+00:00", "userDisplayName": s.display_name,
        "userPrincipalName": s.upn, "userId": s.user_id, "appId": APP_IDS[s.app], "appDisplayName": s.app,
        "ipAddress": s.ip, "status": status, "clientAppUsed": s.client_app, "userAgent": s.user_agent,
        "deviceDetail": _device(s.user_agent), "location": {"city": s.city, "countryOrRegion": s.country},
        "correlationId": s.correlation_id, "conditionalAccessStatus": s.ca_status,
        "appliedConditionalAccessPolicies": [],
        "authenticationRequirement": ("multiFactorAuthentication" if s.mfa_detail or s.error_code in MFA_REQUIRED
                                      else "singleFactorAuthentication"),
        "isInteractive": s.interactive, "tokenIssuerType": "AzureAD",
        "authenticationDetails": _steps(digits + "+00:00", s, synced=client.ad_domain is not None),
        "riskDetail": "none", "riskLevelAggregated": "none", "riskLevelDuringSignIn": "none", "riskState": "none",
        "userType": "Member",
    }
    if s.mfa_detail:
        properties["mfaDetail"] = {"authMethod": s.mfa_detail, "authDetail": None}
    record: dict[str, object] = {
        "time": digits + "Z", "resourceId": f"/tenants/{client.tenant_id}/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity", "operationVersion": "1.0", "category": SIGNIN_CATEGORIES[s.interactive],
        "tenantId": client.tenant_id, "resultType": str(s.error_code), "resultSignature": "None",
        **({"resultDescription": s.failure_reason} if s.error_code else {}),
        "durationMs": 0, "callerIpAddress": s.ip, "correlationId": s.correlation_id, "identity": s.display_name,
        "Level": 4, "location": s.country, "properties": properties,
    }
    return Event(time=time, index=IDX_CLOUD, sourcetype="azure:monitor:aad", source="azure_eventhub",
                 host=client.domain, client=client.key, raw=json.dumps(record, separators=(",", ":")))
