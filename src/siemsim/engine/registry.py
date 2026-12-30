"""The incident families that exist. Built-in ones register themselves when siemsim.scenarios is imported."""
from __future__ import annotations

import importlib

from siemsim.engine.family import Family

_FAMILIES: dict[str, Family] = {}


def register(family: Family) -> Family:
    known = _FAMILIES.get(family.family_id)
    if known is not None and known is not family:
        raise ValueError(f"two incident families are called {family.family_id!r}")
    _FAMILIES[family.family_id] = family
    return family


def families() -> list[Family]:
    """Every registered family, by id, so a shift planned from a seed always sees them in the same order."""
    return [_FAMILIES[family_id] for family_id in sorted(_FAMILIES)]


def get_family(family_id: str) -> Family:
    try:
        return _FAMILIES[family_id]
    except KeyError:
        raise KeyError(f"no incident family is called {family_id!r}") from None


def load_builtin_families() -> list[Family]:
    importlib.import_module("siemsim.scenarios")
    return families()
