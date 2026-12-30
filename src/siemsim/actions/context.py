"""What every action needs: the world, record numbers, processes, and stable identities (SIDs, logon IDs).

Identities are derived from the world seed and the names involved, never stored, so a restarted generator
gives the same person the same SID and the same session the same logon ID.
"""
from __future__ import annotations

import hashlib
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from random import Random
from zoneinfo import ZoneInfo

from siemsim.formats.event import Event, EventGroup
from siemsim.formats.records import RecordCounter
from siemsim.world.model import Client, Host, Person, World

SYSTEM = "NT AUTHORITY\\SYSTEM"
SYSTEM_SID = "S-1-5-18"
NULL_SID = "S-1-0-0"
SYSTEM_LOGON_ID = "0x3e7"
AZURE_AD = "AzureAD"
WORKGROUP = "WORKGROUP"
WELL_KNOWN_SIDS = {"NT AUTHORITY\\SYSTEM": SYSTEM_SID, "NT AUTHORITY\\LOCAL SERVICE": "S-1-5-19",
                   "NT AUTHORITY\\NETWORK SERVICE": "S-1-5-20"}
WELL_KNOWN_LOGON_IDS = {"NT AUTHORITY\\SYSTEM": "0x3e7", "NT AUTHORITY\\LOCAL SERVICE": "0x3e5",
                        "NT AUTHORITY\\NETWORK SERVICE": "0x3e4"}
ADMIN_ROLES = frozenset({"it_admin", "msp_tech"})
EXPLORER = r"C:\Windows\explorer.exe"
# Services start when the machine boots; the simulated fleet last rebooted for Patch Tuesday.
BOOT = datetime(2026, 11, 10, 9, 0, tzinfo=timezone.utc)


def stable(*parts: object) -> int:
    """A 64-bit number fixed by its arguments, for IDs that must come out the same after a restart."""
    return int.from_bytes(hashlib.sha256("\x1f".join(map(str, parts)).encode()).digest()[:8], "big")


def stable_guid(*parts: object) -> str:
    return str(uuid.UUID(bytes=hashlib.sha256("\x1f".join(map(str, parts)).encode()).digest()[:16], version=4))


@dataclass(frozen=True)
class ProcInfo:
    host: str
    pid: int
    guid: str
    image: str
    command_line: str
    user: str


def _epoch(at: datetime) -> int:
    return int(at.timestamp())


class ProcessTable:
    """Process IDs and Sysmon process GUIDs, derived from a hash of what a process is rather than stored."""

    def __init__(self, seed: int = 0):
        self.seed = seed

    def _info(self, host: Host, image: str, command_line: str, user: str, started: int, *key: object) -> ProcInfo:
        h = stable(self.seed, host.name, image, command_line, user, started, *key)
        pid = 1000 + (h % 11000) * 4
        machine = zlib.crc32(f"{self.seed}:{host.name}".encode())
        guid = (f"{{{machine:08x}-{started & 0xFFFF:04x}-{started >> 16 & 0xFFFF:04x}-{h >> 20 & 0xFFFF:04x}-"
                f"0000{h >> 36 & 0xFFFF:04x}{h >> 52 & 0xFF:02x}00}}")
        return ProcInfo(host.name, pid, guid, image, command_line, user)

    def session_root(self, host: Host, user: str, day: date) -> ProcInfo:
        """The user's explorer.exe for that day's logon session."""
        started = _epoch(datetime.combine(day, time(5), tzinfo=timezone.utc)) + stable(host.name, user, day) % 3600
        return self._info(host, EXPLORER, EXPLORER, user, started, "session", day.isoformat())

    def service(self, host: Host, image: str, command_line: str | None = None) -> ProcInfo:
        """A long-running SYSTEM process started at boot (lsass.exe, services.exe, an agent). Hosts such as
        svchost.exe run once per command line."""
        started = _epoch(BOOT) + stable(host.name, image) % 600
        return self._info(host, image, command_line or image, SYSTEM, started, "service")

    def child(self, parent: ProcInfo, host: Host, image: str, command_line: str, user: str, at: datetime) -> ProcInfo:
        return self._info(host, image, command_line, user, _epoch(at), parent.guid, at.isoformat())


@dataclass
class ActionContext:
    world: World
    tz: ZoneInfo
    records: RecordCounter
    procs: ProcessTable
    rng: Random
    _names: dict[str, dict[str, Person]] = field(default_factory=dict, init=False, repr=False)

    # --- who and where --------------------------------------------------------------------------

    def client_of(self, host: Host) -> Client:
        return self.world.client(host.client)

    def domain_controllers(self, client: Client) -> list[Host]:
        return [h for h in client.hosts if "dc" in h.roles]

    def dc(self, client: Client) -> Host | None:
        """A domain controller to authenticate against, or None for a cloud-only client."""
        dcs = self.domain_controllers(client)
        return self.rng.choice(dcs) if dcs else None

    def pdc(self, client: Client) -> Host | None:
        """The DC holding the PDC emulator role, which processes lockouts."""
        dcs = self.domain_controllers(client)
        return dcs[0] if dcs else None

    def is_admin(self, client: Client, account: str) -> bool:
        """Administrator, the client's IT admins and privileged service accounts, and the MSP's technicians, who
        administer every client."""
        person = self.person_named(client, account) or self.technician(account)
        return account.lower() == "administrator" or (
            person is not None and (person.role in ADMIN_ROLES or person.privileged))

    def technician(self, account: str) -> Person | None:
        """The MSP technician an account (rmit-...) belongs to, at whichever client they sign in."""
        return next((p for p in self.world.msp.people if p.sam.lower() == account.lower()), None)

    # --- names as Windows writes them -----------------------------------------------------------

    def windows_name(self, person: Person) -> str:
        """sAMAccountName for AD users; Entra-joined Windows shows the display name without spaces."""
        return person.sam if self.world.client(person.client).ad_domain else person.display_name.replace(" ", "")

    def windows_domain(self, person: Person) -> str:
        return self.world.client(person.client).ad_domain or AZURE_AD

    def windows_user(self, person: Person) -> str:
        return f"{self.windows_domain(person)}\\{self.windows_name(person)}"

    def person_named(self, client: Client, account: str) -> Person | None:
        if client.key not in self._names:
            self._names[client.key] = {self.windows_name(p).lower(): p for p in client.people}
        return self._names[client.key].get(account.lower())

    def machine_domain(self, host: Host) -> str:
        return self.client_of(host).ad_domain or WORKGROUP

    def realm(self, client: Client) -> str:
        assert client.ad_fqdn, f"{client.key} has no Active Directory"
        return client.ad_fqdn.upper()

    # --- security identifiers -------------------------------------------------------------------

    def _sub_authorities(self, *parts: object) -> str:
        h = stable(self.world.seed, *parts)
        return "-".join(str(1_000_000_000 + (h >> shift & 0xFFFFFFF) * 11 % 3_000_000_000) for shift in (0, 21, 42))

    def domain_sid(self, client: Client) -> str:
        return f"S-1-5-21-{self._sub_authorities('domain', client.key)}"

    def machine_sid(self, host: Host) -> str:
        return f"S-1-5-21-{self._sub_authorities('machine', host.name)}"

    def object_id(self, person: Person) -> str:
        """The person's Entra ID object ID."""
        return stable_guid(self.world.seed, "entra", person.id)

    def sid(self, person: Person) -> str:
        client = self.world.client(person.client)
        if not client.ad_domain:
            raw = uuid.UUID(self.object_id(person)).bytes
            return "S-1-12-1-" + "-".join(str(int.from_bytes(raw[i:i + 4], "little")) for i in range(0, 16, 4))
        return f"{self.domain_sid(client)}-{1104 + client.people.index(person)}"

    def computer_sid(self, host: Host) -> str:
        client = self.client_of(host)
        return f"{self.domain_sid(client)}-{1104 + len(client.people) + client.hosts.index(host)}"

    def account_sid(self, host: Host, account: str, domain: str) -> str:
        """The SID of DOMAIN\\account as `host` would resolve it."""
        well_known = WELL_KNOWN_SIDS.get(f"{domain}\\{account}".upper())
        if well_known:
            return well_known
        client = self.client_of(host)
        person = self.person_named(client, account)
        if person is not None and domain.upper() in (self.windows_domain(person).upper(), AZURE_AD.upper()):
            return self.sid(person)
        if domain.upper() == (client.ad_domain or "").upper():
            return f"{self.domain_sid(client)}-{20_000 + stable(account.lower()) % 50_000}"
        if account.lower() == "administrator":
            return f"{self.machine_sid(host)}-500"
        return f"{self.machine_sid(host)}-{1001 + stable(account.lower()) % 50}"

    def split_account(self, host: Host, account: str) -> tuple[str, str]:
        """("jdoe", "IRONVALE") from "IRONVALE\\jdoe"; a bare name belongs to the host's domain, else the host."""
        if "\\" in account:
            domain, name = account.split("\\", 1)
            return name, domain
        return account, self.client_of(host).ad_domain or host.name

    # --- sessions ---------------------------------------------------------------------------------

    def logon_id(self, host: Host, account: str, day: date) -> str:
        """The logon ID of an account's interactive session on a host that day (sessions don't span midnight)."""
        return hex(0x100000 + stable(self.world.seed, "logon", host.name, account.lower(), day) % 0x7FF00000)

    def logon_guid(self, host: Host, logon_id: str, day: date) -> str:
        """Sysmon's LogonGuid, which embeds the logon ID the way Sysmon does."""
        machine = zlib.crc32(f"{self.procs.seed}:{host.name}".encode())
        started = _epoch(datetime.combine(day, time(5), tzinfo=timezone.utc))
        value = int(logon_id, 16).to_bytes(8, "little").hex()
        return f"{{{machine:08x}-{started & 0xFFFF:04x}-{started >> 16 & 0xFFFF:04x}-{value[:4]}-{value[4:]}}}"

    def local_day(self, at: datetime) -> date:
        return at.astimezone(self.tz).date()

    # --- building groups --------------------------------------------------------------------------

    def times(self, at: datetime, count: int) -> list[datetime]:
        """`count` ascending times starting near `at`, all within two seconds, with millisecond jitter."""
        step = max(3, 1900 // max(count, 1))
        offset = self.rng.randint(0, 40)
        out = []
        for _ in range(count):
            out.append(at + timedelta(milliseconds=offset))
            offset += self.rng.randint(3, step)
        return out

    def record(self, host: Host, channel: str) -> int:
        return self.records.next(host.name, channel)

    def port(self) -> str:
        return str(self.rng.randint(49152, 65535))


def group(events: list[Event]) -> EventGroup:
    return EventGroup(tuple(sorted(events, key=lambda e: e.time)))
