import pytest

from siemsim.splunk.admin import INDEX_SHARES, apply_storage_cap, set_user_timezone, storage_split


@pytest.mark.splunk
def test_storage_cap_reaches_splunk(search):
    def sizes():
        return {i: int(search.get(f"/servicesNS/nobody/siemsim/data/indexes/{i}")["entry"][0]["content"]
                       ["maxTotalDataSizeMB"]) for i in INDEX_SHARES}
    try:
        apply_storage_cap(search, 21)
        assert sizes() == storage_split(21)
    finally:
        apply_storage_cap(search, 20)
    assert sizes() == storage_split(20)


@pytest.mark.splunk
def test_user_timezone_reaches_splunk(search):
    prefs = "/servicesNS/admin/user-prefs/data/user-prefs/general"
    try:
        set_user_timezone(search, "America/Chicago")
        assert search.get(prefs)["entry"][0]["content"]["tz"] == "America/Chicago"
    finally:
        set_user_timezone(search, "")
    assert search.get(prefs)["entry"][0]["content"].get("tz", "") == ""
