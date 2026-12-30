"""Splunk administration through its REST API: how much each index may store."""
from __future__ import annotations

from fractions import Fraction

from siemsim.splunk.search import SplunkSearch

INDEX_SHARES = {"wineventlog": Fraction(45, 100), "sysmon": Fraction(25, 100), "firewall": Fraction(175, 1000),
                "o365": Fraction(125, 1000)}


def storage_split(total_gb: int) -> dict[str, int]:
    """Each index's share of the cap in MB; what rounding leaves over goes to the largest, so they add up."""
    total = total_gb * 1024
    split = {index: int(total * share) for index, share in INDEX_SHARES.items()}
    split["wineventlog"] += total - sum(split.values())
    return split


def apply_storage_cap(search: SplunkSearch, total_gb: int) -> None:
    """Set each index's maxTotalDataSizeMB; Splunk deletes an index's oldest data once it's full."""
    for index, mb in storage_split(total_gb).items():
        search.post(f"/servicesNS/nobody/siemsim/data/indexes/{index}", {"maxTotalDataSizeMB": str(mb)})


USER_PREFS = "/servicesNS/{user}/user-prefs/data/user-prefs/general"


def set_user_timezone(search: SplunkSearch, tz: str, user: str = "admin") -> None:
    """Make Splunk Web show times in `tz`; empty means the server's own zone (UTC in the container). Splunk Free
    refuses /services/authentication/users (it needs the Auth license feature), so this sets the user's display
    preference, which Splunk Web uses (searches over the REST API keep rendering in the server's zone)."""
    search.post(USER_PREFS.format(user=user), {"tz": tz})
