import threading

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
