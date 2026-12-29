import json
import re
from dataclasses import replace

from siemsim.formats.o365 import render_audit
from siemsim.formats.validate import parse_fields, validate

GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
RULE = {"Parameters": [{"Name": "Name", "Value": "."}, {"Name": "DeleteMessage", "Value": "True"},
                       {"Name": "SubjectContainsWords", "Value": "invoice;payment"}]}


def test_audit_new_inbox_rule_shape(world, T):
    law = world.client("law")
    event = render_audit(T, law, "New-InboxRule", "Exchange", "jane.doe@ashfordkerr.com", "73.45.12.9", 1, RULE)
    assert validate(event) == []
    record = json.loads(event.raw)
    for key in ("CreationTime", "Id", "Operation", "OrganizationId", "RecordType", "ResultStatus", "UserKey",
                "UserType", "Workload", "ClientIP", "UserId"):
        assert key in record, key
    assert GUID.fullmatch(record["Id"]) and record["OrganizationId"] == law.tenant_id
    assert (record["Operation"], record["CreationTime"], record["UserId"]) == ("New-InboxRule", "2026-12-09T16:30:00", "jane.doe@ashfordkerr.com")
    assert record["Parameters"][1] == {"Name": "DeleteMessage", "Value": "True"}
    assert (event.sourcetype, event.index, event.source, event.client) == (
        "o365:management:activity", "o365", "o365_management_activity", "law")
    fields = parse_fields(event)
    assert fields["Operation"] == "New-InboxRule"
    assert fields["Parameters{}.Name"] == ["Name", "DeleteMessage", "SubjectContainsWords"]
    assert fields["Parameters{}.Value"] == [".", "True", "invoice;payment"]


def test_audit_rejects_unknown_operation(world, T):
    assert validate(render_audit(T, world.client("law"), "Remove-Universe", "Exchange", "jane.doe@ashfordkerr.com", "73.45.12.9", 1))


def test_audit_record_type_and_workload_must_match_operation(world, T):
    law = world.client("law")
    assert validate(render_audit(T, law, "New-InboxRule", "Exchange", "jane.doe@ashfordkerr.com", "73.45.12.9", 8))
    assert validate(render_audit(T, law, "FileDownloaded", "Exchange", "jane.doe@ashfordkerr.com", "73.45.12.9", 6))
    assert validate(render_audit(T, law, "FileDownloaded", "OneDrive", "jane.doe@ashfordkerr.com", "73.45.12.9", 6)) == []


def test_audit_ids_differ_per_record(world, T):
    law = world.client("law")
    first = render_audit(T, law, "FileAccessed", "SharePoint", "jane.doe@ashfordkerr.com", "73.45.12.9", 6, {"ObjectId": "a"})
    second = render_audit(T, law, "FileAccessed", "SharePoint", "jane.doe@ashfordkerr.com", "73.45.12.9", 6, {"ObjectId": "b"})
    assert json.loads(first.raw)["Id"] != json.loads(second.raw)["Id"]
    record = json.loads(first.raw)
    del record["UserKey"]
    assert validate(replace(first, raw=json.dumps(record)))
