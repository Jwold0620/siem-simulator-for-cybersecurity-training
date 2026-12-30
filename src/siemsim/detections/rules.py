"""Detection rules: one TOML file each, in a folder the trainee can read and add to.

A rule's keys are the Rule fields. Its search must output client, first_seen and last_seen (epoch seconds) and a
column for each of its entity_fields; the runner checks that on every run.
"""
import re
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

from siemsim.grading.attack_ids import REPLACED, canonical

SEVERITIES = ("low", "medium", "high", "critical")
REQUIRED_COLUMNS = ("client", "first_seen", "last_seen")
_ID = re.compile(r"[a-z0-9][a-z0-9_-]*")
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    schedule_minutes: int
    lookback_minutes: int
    mitre: tuple[str, ...]
    description: str
    entity_fields: tuple[str, ...]
    spl: str


_KEYS = tuple(f.name for f in fields(Rule))


class _Bad(Exception):
    pass


def load_rules(directory: Path) -> tuple[list[Rule], list[str]]:
    """Every *.toml rule in directory, by file name, and one message per file that isn't a usable rule (it names
    the file and what's wrong). Nothing here raises: a broken file must not stop the other rules."""
    directory = Path(directory)
    if not directory.is_dir():
        return [], [f"{directory}: no such folder, so there are no detection rules"]
    rules: list[Rule] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for path in sorted(directory.glob("*.toml")):
        try:
            rule = _rule(path)
        except _Bad as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        if rule.id in seen:
            errors.append(f"{path.name}: id {rule.id} is already used by {seen[rule.id]}")
            continue
        seen[rule.id] = path.name
        rules.append(rule)
    return rules, errors


def _rule(path: Path) -> Rule:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise _Bad("isn't UTF-8 text") from None
    except tomllib.TOMLDecodeError as exc:
        raise _Bad(f"isn't valid TOML ({exc})") from None
    missing = [k for k in _KEYS if k not in data]
    if missing:
        raise _Bad(f"missing {', '.join(missing)}")
    unknown = sorted(set(data) - set(_KEYS))
    if unknown:
        raise _Bad(f"unknown key {', '.join(unknown)}; a rule has {', '.join(_KEYS)}")
    rule_id = _text(data, "id")
    if not _ID.fullmatch(rule_id):
        raise _Bad(f"id {rule_id!r} must be lower-case letters, digits, _ or -")
    severity = _text(data, "severity")
    if severity not in SEVERITIES:
        raise _Bad(f"severity {severity!r} isn't one of {', '.join(SEVERITIES)}")
    return Rule(rule_id, _text(data, "name"), severity, _minutes(data, "schedule_minutes"),
                _minutes(data, "lookback_minutes"), _techniques(data), _text(data, "description"),
                _entity_fields(data), _text(data, "spl"))


def _text(data: dict, key: str) -> str:
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise _Bad(f"{key} must be some text")
    return value.strip()


def _minutes(data: dict, key: str) -> int:
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _Bad(f"{key} must be a whole number of minutes, at least 1")
    return value


def _strings(data: dict, key: str) -> list[str]:
    value = data[key]
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise _Bad(f"{key} must be a list of at least one quoted value")
    return value


def _techniques(data: dict) -> tuple[str, ...]:
    ids = []
    for value in _strings(data, "mitre"):
        tid = canonical(value)
        if tid is None:
            raise _Bad(f"mitre: {value!r} isn't an ATT&CK technique this range knows")
        if value.strip().upper() in REPLACED:
            raise _Bad(f"mitre: MITRE replaced {value.strip().upper()} with {tid}; use {tid}")
        ids.append(tid)
    return tuple(ids)


def _entity_fields(data: dict) -> tuple[str, ...]:
    names = _strings(data, "entity_fields")
    for name in names:
        if not _FIELD.fullmatch(name):
            raise _Bad(f"entity_fields: {name!r} isn't a Splunk field name (letters, digits, _ and .)")
        if name in REQUIRED_COLUMNS:
            raise _Bad(f"entity_fields: {name} is always in the results; list only the entities")
    if len(set(names)) != len(names):
        raise _Bad(f"entity_fields lists {', '.join(sorted({n for n in names if names.count(n) > 1}))} twice")
    return tuple(names)
