from importlib.resources import files

from siemsim.grading.attack_ids import REPLACED, TECHNIQUES, canonical, parent

ATTRIBUTION = ('"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of '
               'The MITRE Corporation."')


def test_attack_ids_parent():
    assert parent("T1110.003") == "T1110" and parent("T1110") == "T1110"
    assert "T1110" in TECHNIQUES and TECHNIQUES["T1110.003"] == "Brute Force: Password Spraying"


def test_every_sub_technique_has_its_parent():
    assert all(parent(t) in TECHNIQUES for t in TECHNIQUES)
    assert 120 <= len(TECHNIQUES) <= 160


def test_revoked_ids_map_to_their_replacements():
    assert canonical(" t1070.001 ") == "T1685.005"  # MITRE moved log clearing to Defense Impairment in 2026
    assert canonical("t1059.001") == "T1059.001" and canonical("T1086") == "T1059.001"
    assert canonical("T9999") is None and canonical("") is None
    assert not set(REPLACED) & set(TECHNIQUES) and set(REPLACED.values()) <= set(TECHNIQUES)


def test_the_list_carries_mitres_copyright_and_license():
    text = files("siemsim.grading").joinpath("data/attack_techniques.csv").read_text(encoding="utf-8")
    assert ATTRIBUTION in text and "hereby grants you a non-exclusive, royalty-free license" in text
