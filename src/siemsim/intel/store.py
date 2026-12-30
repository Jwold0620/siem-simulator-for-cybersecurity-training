"""Seed and query the Intel reputation table. seed_world fills it from the world (well-known services, client
egress, staff homes and common software); lookup answers a trainee's query, normalizing it first."""
from __future__ import annotations

import hashlib
import ipaddress

from siemsim.actions.process import IMAGES, hashes
from siemsim.db import Store
from siemsim.engine.family import IntelEntry, UNKNOWN_SUMMARY
from siemsim.grading.normalize import normalize_indicator
from siemsim.world.addresses import WELL_KNOWN, geolocate
from siemsim.world.model import World

SERVICE_LABEL = {
    "google_dns": "Google Public DNS", "cloudflare_dns": "Cloudflare DNS", "quad9_dns": "Quad9 DNS",
    "google_web": "Google web services", "microsoft_entra_id": "Microsoft Entra ID",
    "microsoft_exchange_online": "Microsoft Exchange Online", "microsoft_sharepoint": "Microsoft SharePoint",
    "microsoft_teams": "Microsoft Teams", "microsoft_windows_update": "Microsoft Windows Update",
    "zoom": "Zoom", "github": "GitHub", "dropbox": "Dropbox", "apple": "Apple",
}
HOME_REPORTED_SHARE = 0.05  # staff homes with a few stale low-confidence reports; the rest are clean
NO_DATA = UNKNOWN_SUMMARY  # identical to an incident's unknown IOC, so an indicator with no record is no tell


class IntelStore:
    def __init__(self, store: Store, world: World):
        self.store = store
        self.world = world

    def seed_world(self) -> None:
        """Fill the reputation table from the world. Idempotent: intel_put replaces, so a re-seed is a no-op."""
        with self.store.transaction():
            for key, ips in WELL_KNOWN.items():
                label = SERVICE_LABEL.get(key, key.replace("_", " ").title())
                for ip in ips:
                    self._put(ip, "ip", "clean", f"{label}: a well-known service endpoint.", ("well-known", key))
            # homes before egress: a staff home drawn from the same address pool can land on a client's egress IP,
            # and the office connection is the truer label, so it wins
            home_ips = sorted({person.home_ip for person in self.world.all_people()})
            flagged = set(self._reported_homes(home_ips))
            for ip in home_ips:
                if ip in flagged:
                    self._put(ip, "ip", "suspicious",
                              "Residential ISP; a few low-confidence reports, over a year old.", ("residential",))
                else:
                    self._put(ip, "ip", "clean", "Residential ISP, no reports.", ("residential",))
            for client in self.world.clients:
                self._put(client.egress_ip, "ip", "clean", f"Office internet connection of {client.name}.",
                          ("egress",))
            for name, (_version, description, _product, company, _original) in IMAGES.items():
                self._put(_sha256(name), "hash", "clean", f"{description} ({company}): signed and prevalent.",
                          ("software", "signed"))

    def lookup(self, q: str) -> IntelEntry:
        """The Intel entry for a query, whitespace stripped and case ignored. An indicator with no record reads the same
        'no reports' line as an incident's own unknown IOC, so the summary is never a tell."""
        indicator = normalize_indicator(q)
        if indicator:
            entry = self.store.intel_get(indicator)
            if entry is not None:
                return entry
        indicator = indicator or q.strip()
        return IntelEntry(indicator, _kind(indicator), "unknown", NO_DATA, (), None, _country(indicator))

    def _put(self, indicator: str, kind: str, verdict: str, summary: str, tags: tuple[str, ...]) -> None:
        self.store.intel_put(IntelEntry(indicator, kind, verdict, summary, tags, None, _country(indicator)))

    @staticmethod
    def _reported_homes(ips: list[str]) -> list[str]:
        """Exactly HOME_REPORTED_SHARE of the homes, chosen by a stable hash so the set never moves."""
        ordered = sorted(ips, key=lambda ip: hashlib.sha256(ip.encode()).hexdigest())
        return ordered[:round(len(ordered) * HOME_REPORTED_SHARE)]


def _kind(indicator: str) -> str:
    try:
        ipaddress.ip_address(indicator)
        return "ip"
    except ValueError:
        pass
    if len(indicator) == 64 and all(c in "0123456789abcdef" for c in indicator):
        return "hash"
    return "domain"


def _country(indicator: str) -> str | None:
    if _kind(indicator) != "ip":
        return None
    located = geolocate(indicator)
    return located[0] if located else None


def _sha256(name: str) -> str:
    return dict(part.split("=", 1) for part in hashes(name).split(","))["SHA256"].lower()
