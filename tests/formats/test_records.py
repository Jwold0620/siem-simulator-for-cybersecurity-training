from siemsim.formats.records import RecordCounter


def test_record_counter_monotonic():
    counter = RecordCounter()
    assert [counter.next("A", "Security"), counter.next("A", "Security")] == [1, 2]
    assert counter.next("A", "Microsoft-Windows-Sysmon/Operational") == 1
    assert counter.next("B", "Security") == 1
    assert RecordCounter.from_dict(counter.to_dict()).next("A", "Security") == 3
