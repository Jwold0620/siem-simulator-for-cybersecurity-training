"""Build the deterministic world from a seed: everything derives from Random(f"world:{seed}")."""
from __future__ import annotations

import ipaddress
import re
import tomllib
import uuid
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from datetime import date, timedelta
from importlib.resources import files
from random import Random
from types import MappingProxyType

from siemsim.world.addresses import external_ip, geolocate
from siemsim.world.model import Client, Host, Person, World

CLIENT_SIZES = {"dental": 15, "law": 40, "nonprofit": 25, "mfg": 1500}
MSP_TECHS = 6
MFG_ENDPOINT_LOGGING_SHARE = 0.25
CLIENT_ORDER = ("dental", "law", "nonprofit", "mfg")
SERVER_OS = "Windows Server 2022 Standard"
# Where people live: almost everyone at home in the US, a few abroad.
HOME_COUNTRIES = {"US": 965, "CA": 10, "MX": 6, "GB": 5, "IN": 5, "DE": 3, "FR": 3, "BR": 3}
# Hires and leavers over the first year: (base, spread) per client size.
TURNOVER = {"mfg": (24, 3), "small": (4, 1)}
LEAVER_ROLES = {"staff", "manager", "volunteer"}


def _data(name: str) -> str:
    return files("siemsim.world").joinpath(f"data/{name}").read_text(encoding="utf-8")


def _letters(text: str) -> str:
    return re.sub(r"[^a-z]", "", text.lower())


class _Builder:
    def __init__(self, seed: int, epoch: date):
        self.rng = Random(f"world:{seed}")
        self.epoch = epoch
        self.spec = tomllib.loads(_data("clients.toml"))
        self.first_names = _data("first_names.txt").split()
        self.last_names = _data("last_names.txt").split()
        self.geo: dict[str, tuple[str, str]] = {}

    def public_ip(self, country: str, kind: str = "residential") -> str:
        while True:
            ip = external_ip(self.rng, country=country, kind=kind)
            if ip not in self.geo:
                self.geo[ip] = geolocate(ip)
                return ip

    def hours(self, dept: dict) -> tuple[float, float]:
        jitter = dept.get("jitter", 0.0)
        shift = round(self.rng.uniform(-jitter, jitter) * 4) / 4 if jitter else 0.0
        return dept["start"] + shift, dept["end"] + shift

    def build_client(self, key: str) -> Client:
        spec = self.spec[key]
        tenant_id = str(uuid.UUID(int=self.rng.getrandbits(128), version=4))
        egress_ip = self.public_ip("US")
        builder = _ClientBuilder(self, key, spec, egress_ip)
        people, hosts = builder.build()
        return Client(
            key=key, name=spec["name"], prefix=spec["prefix"], domain=spec["domain"],
            ad_domain=spec.get("ad_domain"), ad_fqdn=spec.get("ad_fqdn"), tenant_id=tenant_id,
            subnet=spec["subnet"], egress_ip=egress_ip, firewall=f"{spec['prefix']}FW01",
            people=people, hosts=hosts)


class _ClientBuilder:
    def __init__(self, world: _Builder, key: str, spec: dict, egress_ip: str):
        self.w = world
        self.rng = world.rng
        self.key = key
        self.spec = spec
        self.egress_ip = egress_ip
        self.people: list[Person] = []
        self.hosts: list[Host] = []
        self.sams: set[str] = set()
        self.upns: set[str] = set()
        self.ips = self._addresses()
        self.counters: Counter[str] = Counter()

    def _addresses(self) -> Iterator[str]:
        net = ipaddress.ip_network(self.spec["subnet"])
        for address in net.hosts():
            if address.packed[-1] >= 10 and address.packed[-1] != 255:
                yield str(address)

    def build(self) -> tuple[tuple[Person, ...], tuple[Host, ...]]:
        for server in self.spec.get("servers", []):
            self.add_host(server["name"], server["kind"], SERVER_OS, tuple(server["roles"]), None)
        depts = self.spec["departments"]
        expected = MSP_TECHS if self.key == "msp" else CLIENT_SIZES[self.key]
        if sum(d["count"] for d in depts) != expected:
            raise ValueError(f"{self.key}: departments add up to {sum(d['count'] for d in depts)}, not {expected}")
        for dept in depts:
            for i in range(dept["count"]):
                role = "manager" if i < dept.get("managers", 0) else dept.get("role", "staff")
                self.add_person(dept, role)
        for account in self.spec.get("service_accounts", []):
            self.add_account(account, "service", "IT")
        for account in self.spec.get("shared_accounts", []):
            self.add_account(account, "shared", depts[-1]["name"])
        for _ in range(self.spec.get("shopfloor_pcs", 0)):
            self.add_host(f"{self.spec['prefix']}SF{self.next_index('SF'):03d}", "workstation",
                          self.spec["workstation_os"], ("shopfloor",), None)
        if self.key != "msp":
            self.add_turnover(depts)
        self.set_endpoint_logging()
        return tuple(self.people), tuple(self.hosts)

    def next_index(self, kind: str) -> int:
        self.counters[kind] += 1
        return self.counters[kind]

    def add_host(self, name: str, kind: str, os: str, roles: tuple[str, ...], user: str | None) -> Host:
        fqdn = f"{name}.{self.spec['ad_fqdn']}" if self.spec.get("ad_fqdn") else name
        host = Host(name=name, client=self.key, kind=kind, os=os, ip=next(self.ips), fqdn=fqdn,
                    roles=roles, logs_endpoint=True, primary_user=user)
        self.hosts.append(host)
        return host

    def account_names(self, first: str, last: str) -> tuple[str, str]:
        base = f"{_letters(first)[:1]}{_letters(last)}"[:18]
        if self.key == "msp":
            base = f"rmit-{base}"
        sam, n = base, 1
        while sam in self.sams:
            n += 1
            sam = f"{base}{n}"
        self.sams.add(sam)
        if self.spec.get("ad_domain"):
            upn = f"{sam}@{self.spec['domain']}"
        else:
            local, n = f"{_letters(first)}.{_letters(last)}", 1
            upn = f"{local}@{self.spec['domain']}"
            while upn in self.upns:
                n += 1
                upn = f"{local}{n}@{self.spec['domain']}"
        self.upns.add(upn)
        return sam, upn

    def add_person(self, dept: dict, role: str, hired: date | None = None) -> Person:
        first = self.rng.choice(self.w.first_names)
        last = self.rng.choice(self.w.last_names)
        sam, upn = self.account_names(first, last)
        start, end = self.w.hours(dept)
        country = self.rng.choices(list(HOME_COUNTRIES), weights=list(HOME_COUNTRIES.values()))[0]
        pid = f"{self.key}-{len(self.people) + 1:04d}"
        workstation = None
        if dept.get("workstation", True) or role == "manager":
            digits = 4 if CLIENT_SIZES.get(self.key, 0) >= 1000 else 3
            name = f"{self.spec['prefix']}WS{self.next_index('WS'):0{digits}d}"
            workstation = self.add_host(name, "workstation", self.spec["workstation_os"], (), pid).name
        person = Person(
            id=pid, client=self.key, first=first, last=last, sam=sam, upn=upn,
            display_name=f"{first} {last}", department=dept["name"], role=role, workstation=workstation,
            start_hour=start, end_hour=end, home_country=country, home_ip=self.w.public_ip(country),
            hired=hired)
        self.people.append(person)
        return person

    def add_account(self, account: dict, role: str, department: str) -> None:
        """An account no one person works as: a service account, or a mailbox several people share."""
        sam = account["sam"]
        self.sams.add(sam)
        upn = f"{sam}@{self.spec['domain']}"
        self.upns.add(upn)
        name = account["display"]
        first, last = name.rsplit(" ", 1)
        self.people.append(Person(
            id=f"{self.key}-{len(self.people) + 1:04d}", client=self.key, first=first, last=last, sam=sam, upn=upn,
            display_name=name, department=department, role=role, workstation=None, start_hour=0.0, end_hour=24.0,
            home_country="US", home_ip=self.egress_ip, privileged=account.get("admin", False)))

    def add_turnover(self, depts: list[dict]) -> None:
        base, spread = TURNOVER["mfg" if self.key == "mfg" else "small"]
        hires = base + self.rng.randint(-spread, spread)
        leavers = base + self.rng.randint(-spread, spread)
        candidates = [p for p in self.people if p.role in LEAVER_ROLES]
        for index in sorted(self.rng.sample(range(len(candidates)), leavers)):
            leaver = candidates[index]
            day = self.w.epoch + timedelta(days=self.rng.randint(1, 365))
            self.people[self.people.index(leaver)] = replace(leaver, leaves=day)
        weights = [d["count"] for d in depts]
        for _ in range(hires):
            dept = self.rng.choices(depts, weights=weights)[0]
            day = self.w.epoch + timedelta(days=self.rng.randint(1, 365))
            self.add_person(dept, "staff" if dept.get("role") in (None, "executive") else dept["role"], hired=day)

    def set_endpoint_logging(self) -> None:
        if self.key != "mfg":
            return
        workstations = [i for i, h in enumerate(self.hosts) if h.kind == "workstation"]
        logging = set(self.rng.sample(workstations, round(len(workstations) * MFG_ENDPOINT_LOGGING_SHARE)))
        for i in workstations:
            if i not in logging:
                self.hosts[i] = replace(self.hosts[i], logs_endpoint=False)


def build_world(seed: int, epoch: date) -> World:
    """The whole world for `seed`; `epoch` is the date of the first start."""
    builder = _Builder(seed, epoch)
    msp = builder.build_client("msp")
    clients = tuple(builder.build_client(key) for key in CLIENT_ORDER)
    return World(seed=seed, msp=msp, clients=clients, geo=MappingProxyType(builder.geo))
