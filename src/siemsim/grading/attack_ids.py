"""The Enterprise ATT&CK techniques this range knows, with MITRE's names (data/attack_techniques.csv)."""
import csv
from importlib.resources import files


def _load() -> tuple[dict[str, str], dict[str, str]]:
    text = files("siemsim.grading").joinpath("data/attack_techniques.csv").read_text(encoding="utf-8")
    techniques: dict[str, str] = {}
    replaced: dict[str, str] = {}
    for row in csv.DictReader(line for line in text.splitlines() if not line.startswith("#")):
        techniques[row["id"]] = row["name"]
        for old in row["replaces"].split():
            replaced[old] = row["id"]
    return techniques, replaced


TECHNIQUES, REPLACED = _load()  # id -> name; a revoked id -> the id MITRE replaced it with


def parent(tid: str) -> str:
    """The technique a sub-technique belongs to (T1110.003 -> T1110); a technique is its own parent."""
    return tid.split(".", 1)[0]


def canonical(tid: str) -> str | None:
    """The id as this range knows it: trimmed and upper-cased, and a revoked id mapped to its replacement. None for
    an id that isn't in the list."""
    value = tid.strip().upper()
    if value in TECHNIQUES:
        return value
    return REPLACED.get(value)
