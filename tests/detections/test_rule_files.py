"""The bundled detection rules in detections/: they load, match the phase-1 rule set, and their fixtures fit them."""
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from random import Random

import pytest

from siemsim.actions.context import ActionContext, ProcessTable
from siemsim.detections.rules import load_rules
from siemsim.formats.records import RecordCounter
from siemsim.formats.validate import validate
from tests.detections.fixtures import FIXTURES, NEAR_MISSES

DETECTIONS = Path(__file__).resolve().parents[2] / "detections"
RULES, ERRORS = load_rules(DETECTIONS)
BY_ID = {rule.id: rule for rule in RULES}
T0 = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
CHECK_MARGIN = 2  # minutes: the runner's search ends a minute before the check, which comes up to a minute later

# id: (severity, mitre, entity_fields, lookback_minutes). Every rule runs every 5 minutes and looks back over its
# logic window plus 5 minutes; a rule that matches single events looks back 10, so each event gets two checks.
PHASE_ONE = {
    "win_failed_then_success": ("high", ("T1110",), ("user", "dest", "src_ip"), 35),
    "win_password_spray": ("high", ("T1110.003",), ("src_ip", "dest"), 20),
    "entra_password_spray": ("high", ("T1110.003",), ("src_ip",), 35),
    "entra_new_country": ("medium", ("T1078.004",), ("user", "src_ip"), 7 * 24 * 60 + 5),
    "entra_mfa_denied_then_success": ("high", ("T1621",), ("user", "src_ip"), 35),
    "o365_external_forward_rule": ("high", ("T1114.003",), ("user", "src_ip"), 10),
    "ps_encoded_command": ("low", ("T1059.001", "T1027"), ("user", "dest"), 10),
    "office_child_shell": ("high", ("T1566.001", "T1204.002"), ("user", "dest"), 10),
    "win_service_installed": ("low", ("T1543.003",), ("dest", "user"), 10),
    "win_admin_group_add": ("medium", ("T1098",), ("user", "dest"), 10),
    "win_log_cleared": ("high", ("T1685.005",), ("user", "dest"), 10),
    "lsass_access": ("critical", ("T1003.001",), ("dest", "user"), 10),
    "rdp_from_internet": ("medium", ("T1133", "T1021.001"), ("user", "dest", "src_ip"), 10),
    "fw_rare_destination": ("medium", ("T1071.001",), ("src", "dest"), 24 * 60 + 5),
    "fw_port_scan": ("low", ("T1046",), ("src",), 15),
}


def build(table, rule_id, world, tz):
    ctx = ActionContext(world, tz, RecordCounter(), ProcessTable(world.seed), Random(7))
    groups, entities = table[rule_id](ctx, world, T0)
    return [e for g in groups for e in g.events], entities


def test_all_rule_files_load():
    assert ERRORS == [] and len(RULES) == 15


def test_every_rule_has_a_fixture():
    assert set(BY_ID) == set(FIXTURES) and set(NEAR_MISSES) <= set(FIXTURES)


def test_rule_files_are_named_after_their_rules():
    for path in DETECTIONS.glob("*.toml"):
        assert tomllib.loads(path.read_text(encoding="utf-8"))["id"] == path.stem


def test_rules_are_the_phase_one_set():
    assert {rule.id: (rule.severity, rule.mitre, rule.entity_fields, rule.lookback_minutes) for rule in RULES} \
        == PHASE_ONE
    assert {rule.schedule_minutes for rule in RULES} == {5}


@pytest.mark.parametrize("rule_id", sorted(PHASE_ONE))
def test_rule_groups_by_its_entities_and_leaves_time_to_the_runner(rule_id):
    rule = BY_ID[rule_id]
    grouped = {f for clause in re.findall(r"\bby ([\w.]+(?:, *[\w.]+)*)", rule.spl) for f in re.split(r", *", clause)}
    assert {"client", *rule.entity_fields} <= grouped
    assert re.search(r"(?i)\b(earliest|latest)\s*=", rule.spl) is None  # the runner sets each check's time range


@pytest.mark.parametrize("rule_id", sorted(PHASE_ONE))
def test_description_says_how_the_rule_misfires(rule_id):
    assert "misfire" in BY_ID[rule_id].description.lower()


def test_encoded_command_rule_shows_its_tuning_exclusion():
    rule = BY_ID["ps_encoded_command"]
    assert "NinjaRMMAgent.exe" in rule.spl and "NinjaRMMAgent.exe" in rule.description


@pytest.mark.parametrize("table, rule_id", [(FIXTURES, r) for r in sorted(FIXTURES)]
                         + [(NEAR_MISSES, r) for r in sorted(NEAR_MISSES)],
                         ids=[f"fixture-{r}" for r in sorted(FIXTURES)] + [f"near-miss-{r}" for r in sorted(NEAR_MISSES)])
def test_fixture_events_are_valid_and_fit_the_rules_lookback(table, rule_id, world, tz):
    events, entities = build(table, rule_id, world, tz)
    assert events and [p for e in events for p in validate(e)] == []
    values = [v for d in (entities if isinstance(entities, list) else [entities]) for v in d.values()]
    assert values and all(any(value in e.raw for e in events) for value in values)
    span = (max(e.time for e in events) - min(e.time for e in events)).total_seconds() / 60
    assert span <= BY_ID[rule_id].lookback_minutes - CHECK_MARGIN
