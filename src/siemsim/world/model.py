"""The simulated MSP world: its clients, their people and their computers."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date
from functools import cached_property


@dataclass(frozen=True)
class Person:
    id: str
    client: str
    first: str
    last: str
    sam: str
    upn: str
    display_name: str
    department: str
    role: str
    workstation: str | None
    start_hour: float
    end_hour: float
    home_country: str
    home_ip: str
    hired: date | None = None
    leaves: date | None = None
    privileged: bool = False  # a service account with local admin rights everywhere (scanning, backups)

    def employed_on(self, day: date) -> bool:
        return (self.hired is None or self.hired <= day) and (self.leaves is None or day < self.leaves)


@dataclass(frozen=True)
class Host:
    name: str
    client: str
    kind: str
    os: str
    ip: str
    fqdn: str
    roles: tuple[str, ...]
    logs_endpoint: bool
    primary_user: str | None


@dataclass(frozen=True)
class Client:
    key: str
    name: str
    prefix: str
    domain: str
    ad_domain: str | None
    ad_fqdn: str | None
    tenant_id: str
    subnet: str
    egress_ip: str
    firewall: str
    people: tuple[Person, ...]
    hosts: tuple[Host, ...]


@dataclass(frozen=True)
class World:
    seed: int
    msp: Client
    clients: tuple[Client, ...]
    geo: Mapping[str, tuple[str, str]] = field(hash=False)

    @cached_property
    def _clients(self) -> dict[str, Client]:
        return {c.key: c for c in (self.msp, *self.clients)}

    @cached_property
    def _people(self) -> dict[str, Person]:
        return {p.id: p for p in self.all_people()}

    @cached_property
    def _hosts(self) -> dict[str, Host]:
        return {h.name: h for h in self.all_hosts()}

    @cached_property
    def _hosts_by_ip(self) -> dict[str, Host]:
        return {h.ip: h for h in self.all_hosts()}

    def client(self, key: str) -> Client:
        return self._clients[key]

    def person(self, id: str) -> Person:
        return self._people[id]

    def host(self, name: str) -> Host:
        return self._hosts[name]

    def host_by_ip(self, ip: str) -> Host | None:
        return self._hosts_by_ip.get(ip)

    def all_people(self) -> Iterator[Person]:
        for client in (self.msp, *self.clients):
            yield from client.people

    def all_hosts(self) -> Iterator[Host]:
        for client in (self.msp, *self.clients):
            yield from client.hosts
