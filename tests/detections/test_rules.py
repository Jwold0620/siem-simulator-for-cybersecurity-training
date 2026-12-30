import pytest

from siemsim.detections.rules import Rule, load_rules

SPL = """index=wineventlog EventCode IN (4624, 4625)
| stats count(eval(EventCode=4625)) AS failures, count(eval(EventCode=4624)) AS successes,
    min(_time) AS first_seen, max(_time) AS last_seen by client, user, dest, src_ip
| where failures >= 10 AND successes > 0"""
VALID = f'''id = "win_failed_then_success"
name = "Many failed logons followed by a success"
severity = "high"
schedule_minutes = 5
lookback_minutes = 35
mitre = ["T1110"]
description = "Ten or more failed logons for one account on one host, then a success."
entity_fields = ["user", "dest", "src_ip"]
spl = """
{SPL}
"""
'''


def write(directory, name, text):
    (directory / name).write_text(text, encoding="utf-8")


def test_load_rules_reports_bad_files(tmp_path):
    write(tmp_path, "good.toml", VALID)
    write(tmp_path, "no_spl.toml", VALID.replace("win_failed_then_success", "other").split("spl =")[0])
    rules, errors = load_rules(tmp_path)
    assert [r.id for r in rules] == ["win_failed_then_success"]
    assert len(errors) == 1 and errors[0].startswith("no_spl.toml: ") and "spl" in errors[0], errors


def test_load_rules_reads_every_field(tmp_path):
    write(tmp_path, "good.toml", VALID)
    write(tmp_path, "README.md", "not a rule")
    rules, errors = load_rules(tmp_path)
    assert errors == []
    assert rules == [Rule("win_failed_then_success", "Many failed logons followed by a success", "high", 5, 35,
                          ("T1110",), "Ten or more failed logons for one account on one host, then a success.",
                          ("user", "dest", "src_ip"), SPL)]


@pytest.mark.parametrize("old, new, fragment", [
    ('severity = "high"', 'severity = "urgent"', "severity"),
    ("schedule_minutes = 5", "schedule_minutes = 0", "schedule_minutes"),
    ("schedule_minutes = 5", 'schedule_minutes = "5"', "schedule_minutes"),
    ("schedule_minutes = 5", "schedule_minutes = true", "schedule_minutes"),
    ("lookback_minutes = 35", "lookback_minutes = -1", "lookback_minutes"),
    ('mitre = ["T1110"]', "mitre = []", "mitre"),
    ('mitre = ["T1110"]', 'mitre = "T1110"', "mitre must be a list"),
    ('mitre = ["T1110"]', 'mitre = ["T9999"]', "T9999"),
    ('mitre = ["T1110"]', 'mitre = ["T1070.001"]', "T1685.005"),
    ('entity_fields = ["user", "dest", "src_ip"]', "entity_fields = []", "entity_fields"),
    ('entity_fields = ["user", "dest", "src_ip"]', 'entity_fields = ["user", "client"]', "client"),
    ('entity_fields = ["user", "dest", "src_ip"]', 'entity_fields = ["src ip"]', "src ip"),
    ('entity_fields = ["user", "dest", "src_ip"]', 'entity_fields = ["user", "user"]', "user"),
    ('id = "win_failed_then_success"', 'id = "Failed Then Success"', "id"),
    ('name = "Many failed logons followed by a success"', 'name = " "', "name"),
    ('description = "Ten', 'description = 7\nnotes = "Ten', "description"),
    ('severity = "high"', 'severity = "high"\nthreshold = 10', "threshold"),
    (f'spl = """\n{SPL}\n"""', 'spl = "  "', "spl"),
    ('id = "win_failed_then_success"', 'id = "win_failed_then_success', "TOML"),
])
def test_load_rules_rejects_each_bad_rule(tmp_path, old, new, fragment):
    assert old in VALID
    write(tmp_path, "bad.toml", VALID.replace(old, new, 1))
    rules, errors = load_rules(tmp_path)
    assert rules == [] and len(errors) == 1 and errors[0].startswith("bad.toml: ") and fragment in errors[0], errors


def test_load_rules_reports_a_file_that_isnt_text(tmp_path):
    (tmp_path / "binary.toml").write_bytes(b"\xff\xfe\x00id")
    rules, errors = load_rules(tmp_path)
    assert rules == [] and len(errors) == 1 and errors[0].startswith("binary.toml: ")


def test_two_rules_cant_share_an_id(tmp_path):
    write(tmp_path, "a.toml", VALID)
    write(tmp_path, "b.toml", VALID)
    rules, errors = load_rules(tmp_path)
    assert len(rules) == 1 and errors == ["b.toml: id win_failed_then_success is already used by a.toml"]


def test_technique_ids_are_upper_cased(tmp_path):
    write(tmp_path, "r.toml", VALID.replace('mitre = ["T1110"]', 'mitre = ["t1110.003", "T1021.001"]'))
    (rule,), errors = load_rules(tmp_path)
    assert errors == [] and rule.mitre == ("T1110.003", "T1021.001")


def test_load_rules_without_the_folder(tmp_path):
    rules, errors = load_rules(tmp_path / "missing")
    assert rules == [] and len(errors) == 1 and "missing" in errors[0]
