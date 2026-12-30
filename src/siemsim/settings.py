"""The settings file (settings.toml): what the user may change, checked when it's read.

Credentials never go here: the Splunk password and HEC token reach the container as environment variables.
"""
from __future__ import annotations

import os
import secrets
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from siemsim.db import Store
from siemsim.timeutil import utcnow

SETTINGS_ENV = "SIEMSIM_SETTINGS"
DEFAULT_PATH = "settings.toml"
MAX_DAILY_MB = 450          # Splunk Free indexes 500 MB a day; three days over it in 30 days disables search
SHIFT_LENGTHS = (60, 90, 120)
TIERS = (1, 2)
STORAGE_GB = (5, 500)


class SettingsError(ValueError):
    """The settings file can't be used; the message names the setting and what it accepts."""


@dataclass(frozen=True)
class WorldSettings:
    seed: int = 0           # 0: pick one at the first start and keep it
    timezone: str = ""      # empty until the console asks the browser; the generator uses UTC until then


@dataclass(frozen=True)
class BudgetSettings:
    daily_mb: int = 400


@dataclass(frozen=True)
class ShiftSettings:
    default_length_min: int = 90
    default_tier: int = 1


@dataclass(frozen=True)
class SplunkSettings:
    hec_url: str = "http://splunk:8088"
    api_url: str = "http://splunk:8089"
    web_url: str = "http://localhost:8000"


@dataclass(frozen=True)
class StorageSettings:
    splunk_max_gb: int = 20


@dataclass(frozen=True)
class PathSettings:
    db: str = "/data/siemsim.db"
    detections: str = "/app/detections"


@dataclass(frozen=True)
class Settings:
    world: WorldSettings = field(default_factory=WorldSettings)
    budget: BudgetSettings = field(default_factory=BudgetSettings)
    shift: ShiftSettings = field(default_factory=ShiftSettings)
    splunk: SplunkSettings = field(default_factory=SplunkSettings)
    storage: StorageSettings = field(default_factory=StorageSettings)
    paths: PathSettings = field(default_factory=PathSettings)

    @property
    def daily_budget_bytes(self) -> int:
        return self.budget.daily_mb * 1_000_000


_SECTIONS = {f.name: f.default_factory for f in fields(Settings)}


def settings_path() -> Path:
    return Path(os.environ.get(SETTINGS_ENV) or DEFAULT_PATH)


def load_settings(path: Path) -> Settings:
    """Read and check a settings file. A missing file means the defaults; a misspelt section or key is an error."""
    if not path.exists():
        return Settings()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"{path} can't be read as a settings file: {exc}") from exc
    unknown = sorted(set(data) - set(_SECTIONS))
    if unknown:
        raise SettingsError(f"{path}: there is no [{unknown[0]}] section (sections: {', '.join(_SECTIONS)})")
    sections = {}
    for name, section in _SECTIONS.items():
        table, defaults = data.get(name, {}), section()
        if not isinstance(table, dict):
            raise SettingsError(f"{path}: {name} must be a [{name}] section")
        known = {f.name for f in fields(section)}
        extra = sorted(set(table) - known)
        if extra:
            raise SettingsError(f"{path}: there is no setting {name}.{extra[0]} (settings: {', '.join(sorted(known))})")
        for key, value in table.items():
            kind = type(getattr(defaults, key))
            if type(value) is not kind:  # True is not a number here, and "400" is text
                wanted = "a whole number" if kind is int else "text in quotes"
                raise SettingsError(f"{path}: {name}.{key} must be {wanted}, not {value!r}")
        sections[name] = section(**table)
    settings = Settings(**sections)
    _check(settings, path)
    return settings


def _check(s: Settings, path: Path) -> None:
    problems = []
    if s.world.seed < 0:
        problems.append("world.seed must be 0 (pick one at the first start) or a positive number")
    if s.world.timezone and not _is_zone(s.world.timezone):
        problems.append(f"world.timezone must be empty or a time zone name such as America/Chicago, "
                        f"not {s.world.timezone!r}")
    if not 1 <= s.budget.daily_mb <= MAX_DAILY_MB:
        problems.append(f"budget.daily_mb must be from 1 to {MAX_DAILY_MB} (Splunk Free indexes at most 500 MB a "
                        f"day, and three days over it in 30 days turns search off), not {s.budget.daily_mb}")
    if s.shift.default_length_min not in SHIFT_LENGTHS:
        problems.append(f"shift.default_length_min must be 60, 90 or 120, not {s.shift.default_length_min}")
    if s.shift.default_tier not in TIERS:
        problems.append(f"shift.default_tier must be 1 or 2, not {s.shift.default_tier}")
    low, high = STORAGE_GB
    if not low <= s.storage.splunk_max_gb <= high:
        problems.append(f"storage.splunk_max_gb must be from {low} to {high}, not {s.storage.splunk_max_gb}")
    if problems:
        raise SettingsError(f"{path}: " + "; ".join(problems))


def _is_zone(name: str) -> bool:
    try:
        ZoneInfo(name)
    except (ValueError, OSError):  # ZoneInfoNotFoundError is a KeyError; malformed names raise ValueError
        return False
    except KeyError:
        return False
    return True


def world_seed(store: Store, settings: Settings) -> int:
    """The settings' seed if it isn't 0; otherwise one picked at the first start and kept (meta `world_seed`)."""
    if settings.world.seed:
        return settings.world.seed
    store.execute("INSERT INTO meta (key, value) VALUES ('world_seed', ?) ON CONFLICT(key) DO NOTHING",
                  (str(secrets.randbelow(2**31 - 1) + 1),))
    return int(store.get_meta("world_seed"))


def world_epoch(store: Store, *, clock: Callable[[], datetime] = utcnow) -> date:
    """The UTC date of the first start (meta `world_epoch`): the world's hires and departures count from it."""
    store.execute("INSERT INTO meta (key, value) VALUES ('world_epoch', ?) ON CONFLICT(key) DO NOTHING",
                  (clock().date().isoformat(),))
    return date.fromisoformat(store.get_meta("world_epoch"))
