import copy
import json
from dataclasses import replace

import pytest

from siemsim.formats.entra import Signin, render_signin
from siemsim.formats.validate import parse_fields, validate


def signin(world, client="mfg", **changes):
    person = world.client(client).people[0]
    country, city = world.geo[person.home_ip]
    values = dict(upn=person.upn, display_name=person.display_name, user_id="9c1f4c1e-3f5d-4b7e-a0a9-6a2f3e1d7b21",
                  ip=person.home_ip, country=country, city=city, app="Office 365 Exchange Online", client_app="Browser",
                  error_code=0, failure_reason="", mfa_detail=None, ca_status="notApplied", interactive=True,
                  user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                  signin_id="3d1b8a54-5f0e-4c2b-9a13-7e6c2d4f8a01", correlation_id="b2e7c9d1-6a4f-4e3b-8c5d-1f2a3b4c5d6e")
    values.update(changes)
    return Signin(**values)


def test_signin_shape(world, T):
    mfg = world.client("mfg")
    event = render_signin(T, mfg, signin(world))
    assert validate(event) == []
    record = json.loads(event.raw)
    assert (record["category"], record["operationName"], record["tenantId"]) == ("SignInLogs", "Sign-in activity", mfg.tenant_id)
    props = record["properties"]
    person = mfg.people[0]
    assert (props["userPrincipalName"], props["ipAddress"], props["status"]["errorCode"]) == (person.upn, person.home_ip, 0)
    assert (props["location"]["countryOrRegion"], props["location"]["city"]) == world.geo[person.home_ip]
    assert record["resultType"] == "0" and record["callerIpAddress"] == person.home_ip
    assert props["isInteractive"] is True and props["authenticationDetails"]
    assert (event.sourcetype, event.index, event.source, event.client) == ("azure:monitor:aad", "o365", "azure_eventhub", "mfg")


def test_failed_signin_has_failure_reason(world, T):
    assert validate(render_signin(T, world.client("mfg"), signin(world, error_code=50126, failure_reason="")))
    good = render_signin(T, world.client("mfg"), signin(
        world, error_code=50126, failure_reason="Error validating credentials due to invalid username or password."))
    assert validate(good) == []
    assert parse_fields(good)["properties.status.errorCode"] == "50126"


def test_validate_rejects_unknown_error_code(world, T):
    assert validate(render_signin(T, world.client("mfg"), signin(world, error_code=12345, failure_reason="Something.")))


def test_mfa_signin_lists_both_steps(world, T):
    record = json.loads(render_signin(T, world.client("mfg"), signin(world, mfa_detail="Mobile app notification")).raw)
    props = record["properties"]
    assert props["authenticationRequirement"] == "multiFactorAuthentication"
    assert [step["authenticationMethod"] for step in props["authenticationDetails"]] == ["Password", "Mobile app notification"]
    assert props["mfaDetail"]["authMethod"] == "Mobile app notification"


def test_noninteractive_signin_uses_its_own_category(world, T):
    event = render_signin(T, world.client("mfg"), signin(world, interactive=False))
    assert validate(event) == []
    assert json.loads(event.raw)["category"] == "NonInteractiveUserSignInLogs"
    record = json.loads(event.raw)
    record["category"] = "SignInLogs"
    assert validate(replace(event, raw=json.dumps(record)))


def test_validate_flags_location_that_disagrees_with_address(world, T):
    assert any("location" in e for e in validate(render_signin(T, world.client("mfg"), signin(world, country="RU"))))


def test_validate_flags_inconsistent_signin_fields(world, T):
    event = render_signin(T, world.client("mfg"), signin(world))
    record = json.loads(event.raw)
    for path, value in ((("resultType",), "50126"), (("properties", "conditionalAccessStatus"), "maybe"),
                        (("properties", "clientAppUsed"), "Carrier pigeon"), (("properties", "appId"), "0000")):
        changed = copy.deepcopy(record)
        target = changed
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        assert any(path[-1] in e for e in validate(replace(event, raw=json.dumps(changed)))), path


def test_render_rejects_unknown_app(world, T):
    with pytest.raises(ValueError):
        render_signin(T, world.client("mfg"), signin(world, app="Totally Real App"))


def test_password_step_says_where_the_password_lives(world, T):
    synced = json.loads(render_signin(T, world.client("mfg"), signin(world)).raw)
    cloud_only = json.loads(render_signin(T, world.client("law"), signin(world, client="law")).raw)
    assert synced["properties"]["authenticationDetails"][0]["authenticationMethodDetail"] == "Password Hash Sync"
    assert cloud_only["properties"]["authenticationDetails"][0]["authenticationMethodDetail"] == "Password in the cloud"


def test_revoked_token_fails_on_the_earlier_sign_in_not_a_password(world, T):
    """After a password change, a phone's saved token stops working: Entra says the earlier sign-in no longer counts
    (50173) and never checks a password."""
    from siemsim.formats.schemas import ENTRA_ERRORS
    reason = ENTRA_ERRORS[50173]
    assert "revoked" in reason and "password" in reason
    event = render_signin(T, world.client("dental"), signin(world, client="dental", error_code=50173,
                                                            failure_reason=reason, interactive=False))
    assert validate(event) == []
    (step,) = json.loads(event.raw)["properties"]["authenticationDetails"]
    assert (step["authenticationMethod"], step["succeeded"], step["authenticationStepResultDetail"]) == (
        "Previously satisfied", False, reason)
