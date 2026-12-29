"""The contract the whole design rests on: Splunk Free accepts HEC data and answers REST searches."""
import uuid
from datetime import datetime, timezone

import pytest

from siemsim.formats.event import Event
from tests.e2e.conftest import wait_count

pytestmark = pytest.mark.splunk


def send(hec, raw: str, *, client: str = "mfg", index: str = "wineventlog") -> None:
    hec.send([Event(time=datetime.now(timezone.utc), index=index, sourcetype="siemsim:contract",
                    source="siemsim:contract", host="CONTRACT-CHECK", client=client, raw=raw)])


def test_free_license_is_active(search):
    groups = search.get("/services/licenser/groups")["entry"]
    active = [g["name"] for g in groups if str(g["content"].get("is_active")).lower() in ("true", "1")]
    assert active == ["Free"]


def test_hec_event_is_searchable(hec, search):
    marker = uuid.uuid4().hex
    send(hec, f"contract check {marker}")
    assert wait_count(search, f'index=wineventlog "{marker}"', 1) == 1


def test_client_indexed_field(hec, search):
    marker = uuid.uuid4().hex
    send(hec, f"client field check {marker}", client="mfg")
    assert wait_count(search, f'client::mfg "{marker}"', 1) == 1
    assert wait_count(search, f'client::law "{marker}"', 0, timeout_s=0) == 0


def test_default_indexes_cover_sim_indexes(hec, search):
    marker = uuid.uuid4().hex
    send(hec, f"default index check {marker}", index="firewall")
    assert wait_count(search, f'"{marker}"', 1) == 1
