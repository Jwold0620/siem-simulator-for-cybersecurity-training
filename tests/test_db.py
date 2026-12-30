import threading
from datetime import datetime, timedelta, timezone

import pytest

from siemsim.db import Store


def test_store_migrate_idempotent(tmp_path):
    store = Store(tmp_path / "data" / "sim.db")  # a missing folder is made
    store.migrate()
    store.set_meta("watermark", "2026-12-10T16:00:00+00:00")
    store.migrate()  # running it again changes nothing and loses nothing
    assert store.get_meta("watermark") == "2026-12-10T16:00:00+00:00"
    tables = {name for (name,) in store.query("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"meta", "ledger"} <= tables
    assert store.query("PRAGMA journal_mode")[0][0] == "wal"
    store.close()


def test_meta_roundtrip(store):
    assert store.get_meta("missing") is None
    store.set_meta("record_counters", "{}")
    store.set_meta("record_counters", '{"MFG-DC01|Security": 7}')
    assert store.get_meta("record_counters") == '{"MFG-DC01|Security": 7}'


def test_ledger_persists_across_reopen(tmp_path):
    path = tmp_path / "sim.db"
    store = Store(path)
    store.migrate()
    store.ledger_add("2026-12-10", 1_000)
    store.ledger_add("2026-12-10", 234)
    store.close()
    again = Store(path)
    again.migrate()
    assert again.ledger_used("2026-12-10") == 1_234 and again.ledger_used("2026-12-11") == 0
    again.close()


def test_store_is_shared_safely_between_threads(store):
    # the generator, the detection runner and the console share one store
    def spend():
        for _ in range(200):
            store.ledger_add("2026-12-10", 5)
    threads = [threading.Thread(target=spend) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert store.ledger_used("2026-12-10") == 8 * 200 * 5


def test_set_metas_writes_all_or_nothing(tmp_path):
    store = Store(tmp_path / "sim.db")
    store.migrate()
    store.set_metas({"watermark": "a", "record_counters": "b"})
    assert (store.get_meta("watermark"), store.get_meta("record_counters")) == ("a", "b")
    with pytest.raises(Exception):
        store.set_metas({"watermark": "c", "record_counters": object()})  # fails halfway
    assert (store.get_meta("watermark"), store.get_meta("record_counters")) == ("a", "b")
    store.close()


def _alert(**changes):
    from siemsim.db import AlertRecord

    at = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
    fields = dict(id=None, rule_id="r", severity="low", client="mfg", title="A rule", entities={"user": "rvasquez"},
                  first_seen=at, last_seen=at, count=1, spl="index=x | search client=\"mfg\"", earliest=1.0,
                  latest=2.0, link="http://splunk/x", status="new", incident_id=None, case_id=None)
    return AlertRecord(**{**fields, **changes})


def test_alert_statuses_are_checked(store):
    alert_id, created = store.upsert_alert(_alert())
    assert created and store.alert(alert_id).status == "new" and store.alert(alert_id).created_at is not None
    store.set_alert_status(alert_id, "closed_fp")
    assert [a.id for a in store.alerts(status="closed_fp")] == [alert_id]
    with pytest.raises(ValueError, match="isn't one of"):
        store.set_alert_status(alert_id, "resolved")
    with pytest.raises(KeyError):
        store.set_alert_status(alert_id + 1, "closed")
    with pytest.raises(KeyError):
        store.alert(alert_id + 1)
    with pytest.raises(KeyError):
        store.upsert_alert(_alert(id=alert_id + 1))


def test_alerts_list_newest_activity_first(store):
    at = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
    ids = [store.upsert_alert(_alert(first_seen=at + timedelta(minutes=m), last_seen=at + timedelta(minutes=m),
                                     entities={"user": f"u{m}"}, client=c))[0] for m, c in ((5, "mfg"), (9, "law"),
                                                                                            (1, "mfg"))]
    assert [a.id for a in store.alerts()] == [ids[1], ids[0], ids[2]]
    assert [a.id for a in store.alerts(client="mfg")] == [ids[0], ids[2]]


def test_rule_runs_keep_each_rules_recent_history(store):
    from siemsim.db import RULE_RUNS_KEPT

    at = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
    for n in range(RULE_RUNS_KEPT + 5):
        store.record_rule_run("busy", n % 2 == 0, None if n % 2 == 0 else "boom", n, at + timedelta(minutes=n))
    store.record_rule_run("quiet", True, None, 0, at)
    assert store.query("SELECT COUNT(*) FROM rule_runs WHERE rule_id = 'busy'") == [(RULE_RUNS_KEPT,)]
    last = store.last_rule_runs()
    assert (last["busy"].rows, last["busy"].ok, last["busy"].error) == (RULE_RUNS_KEPT + 4, True, None)
    assert last["quiet"].at == at


def test_incidents_between_finds_a_clients_incidents_under_way(store):
    from siemsim.engine.family import IncidentPlan, IncidentTruth

    at = datetime(2026, 12, 9, 16, 30, tzinfo=timezone.utc)
    shift = store.create_shift(at, at + timedelta(hours=2), 1, 120)
    for incident_id, client, start in (("a", "mfg", 0), ("b", "law", 0), ("c", "mfg", 60)):
        truth = IncidentTruth("fam", "t", "malicious", client)
        begin = at + timedelta(minutes=start)
        store.add_incident(IncidentPlan(incident_id, "fam", False, client, 1, 1, begin, begin + timedelta(minutes=30),
                                        [], truth, []), shift)
    store.end_incidents(["a"])  # ended incidents still count: their alerts can arrive late
    assert [i.id for i in store.incidents_between("mfg", at + timedelta(minutes=30), at + timedelta(minutes=60))] == \
        ["a", "c"]
    assert [i.id for i in store.incidents_between("mfg", at + timedelta(minutes=31), at + timedelta(minutes=59))] == []
