from urllib.parse import parse_qs

import httpx
import pytest

from siemsim.splunk.admin import INDEX_SHARES, apply_storage_cap, set_user_timezone, storage_split
from siemsim.splunk.search import SplunkSearch, SplunkSearchError


def search_with(handler):
    return SplunkSearch("http://splunk:8089", "admin", "pw", transport=httpx.MockTransport(handler))


def test_apply_storage_cap_splits_by_share():
    posts = []

    def handler(request):
        posts.append((request.method, request.url.path, parse_qs(request.content.decode())))
        return httpx.Response(200, json={"entry": []})
    apply_storage_cap(search_with(handler), 20)
    assert len(posts) == 4 and all(m == "POST" and p.startswith("/servicesNS/nobody/siemsim/data/indexes/")
                                   for m, p, _ in posts)
    sizes = {p.rsplit("/", 1)[1]: int(form["maxTotalDataSizeMB"][0]) for _, p, form in posts}
    assert sizes == {"wineventlog": 9216, "sysmon": 5120, "firewall": 3584, "o365": 2560}
    assert sum(sizes.values()) == 20480


def test_storage_split_always_adds_up():
    # exact shares: with a float 0.175, 45 GB would give firewall 8063 MB and wineventlog the spare one
    assert storage_split(45) == {"wineventlog": 20736, "sysmon": 11520, "firewall": 8064, "o365": 5760}
    for gb in (5, 7, 33, 500):
        split = storage_split(gb)
        assert sum(split.values()) == gb * 1024 and set(split) == set(INDEX_SHARES)
        assert all(abs(split[i] - gb * 1024 * share) < 1 + (i == "wineventlog") * 3 for i, share in INDEX_SHARES.items())


def test_apply_storage_cap_reports_splunks_refusal():
    def handler(request):
        return httpx.Response(400, json={"messages": [{"type": "ERROR", "text": "Index not found"}]})
    with pytest.raises(SplunkSearchError, match="Index not found"):
        apply_storage_cap(search_with(handler), 20)


def test_set_user_timezone_posts_tz():
    # Splunk Free refuses /services/authentication/users ("Requires license feature='Auth'", HTTP 402), so the zone
    # goes in the user's preferences, which Splunk Web uses to display times (checked against Splunk 10.9.0.3)
    posts = []

    def handler(request):
        posts.append((request.method, request.url.path, parse_qs(request.content.decode(), keep_blank_values=True)))
        return httpx.Response(200, json={"entry": [{"content": {"tz": "Pacific/Honolulu"}}]})
    set_user_timezone(search_with(handler), "Pacific/Honolulu")
    set_user_timezone(search_with(handler), "")  # empty: back to the server's zone (UTC in the container)
    assert posts == [("POST", "/servicesNS/admin/user-prefs/data/user-prefs/general", {"tz": ["Pacific/Honolulu"]}),
                     ("POST", "/servicesNS/admin/user-prefs/data/user-prefs/general", {"tz": [""]})]
