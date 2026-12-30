"""Read the names people and logs use for accounts, computers and indicators, and resolve them to the world's ids.

Logs and trainees spell one account many ways (IRONVALE\\rvasquez, rvasquez@ironvale.com, Rachel Vasquez,
AzureAD\\RachelVasquez); matching and grading compare what they resolve to.
"""
import ipaddress
import weakref

from siemsim.world.model import Client, World

_QUOTES = "\"'"


def _clean(value: str) -> str:
    return value.strip().strip(_QUOTES).strip()


class _Accounts:
    """Every spelling of every account, per client (with the MSP's technicians, who sign in everywhere), and every
    name of every computer."""

    def __init__(self, world: World) -> None:
        self.people = {c.key: _people(c) for c in (world.msp, *world.clients)}
        self.domains = {c.key: {d.casefold() for d in (c.domain, c.ad_fqdn) if d} for c in (world.msp, *world.clients)}
        self.msp = world.msp.key
        self.hosts = {}
        for host in world.all_hosts():
            self.hosts[host.name.casefold()] = host.name
            self.hosts[host.fqdn.casefold()] = host.name


def _people(client: Client) -> dict[str, set[str]]:
    names: dict[str, set[str]] = {}
    for p in client.people:
        for form in (p.id, p.sam, p.upn, p.display_name, p.display_name.replace(" ", "")):
            names.setdefault(form.casefold(), set()).add(p.id)
    return names


_INDEX: dict[int, tuple[weakref.ref, _Accounts]] = {}


def _accounts(world: World) -> _Accounts:
    entry = _INDEX.get(id(world))
    if entry is None or entry[0]() is not world:
        entry = (weakref.ref(world), _Accounts(world))
        _INDEX[id(world)] = entry
    return entry[1]


def normalize_user(value: str, world: World, client: str) -> str | None:
    """The person id an account name points to at a client: sam, DOMAIN\\sam, UPN, sam@ad-domain, display name
    (with or without spaces) or the id itself, in any case. The MSP's technicians resolve at every client. None for
    a name that points to no one, or to more than one person."""
    accounts = _accounts(world)
    name = _clean(value).casefold()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    if not name:
        return None
    for key in dict.fromkeys((client, accounts.msp)):
        names = accounts.people.get(key, {})
        ids = names.get(name)
        if ids is None and "@" in name:
            local, domain = name.rsplit("@", 1)
            if domain in accounts.domains.get(key, ()):
                ids = names.get(local)
        if ids is not None:
            return next(iter(ids)) if len(ids) == 1 else None
    return None


def normalize_host(value: str, world: World) -> str | None:
    """The host a name points to: short name, FQDN, machine account (NAME$), UNC prefix (\\\\NAME) or the host's
    internal address, in any case. None for a name that isn't one of the world's computers."""
    name = _clean(value).lstrip("\\").rstrip(".").rstrip("$")
    try:
        host = world.host_by_ip(str(ipaddress.ip_address(name)))
        return host.name if host else None
    except ValueError:
        return _accounts(world).hosts.get(name.casefold())


def normalize_indicator(value: str) -> str | None:
    """An address or domain as Intel and the answer key keep it: trimmed, lower-case, refanged (evil[.]com) and
    without a trailing dot; addresses in their standard form. None for an empty value."""
    text = _clean(value).replace("[.]", ".").replace("(.)", ".").rstrip(".").casefold()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text
