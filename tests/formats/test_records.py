from siemsim.formats.records import RecordCounter


def test_record_counter_monotonic():
    counter = RecordCounter()
    assert [counter.next("A", "Security"), counter.next("A", "Security")] == [1, 2]
    assert counter.next("A", "Microsoft-Windows-Sysmon/Operational") == 1
    assert counter.next("B", "Security") == 1
    assert RecordCounter.from_dict(counter.to_dict()).next("A", "Security") == 3


def test_renumber_makes_records_climb_with_time_without_gaps():
    from datetime import UTC, datetime, timedelta

    from siemsim.formats.event import EventGroup
    from siemsim.formats.fortigate import render_fortigate
    from siemsim.formats.records import renumber
    from siemsim.formats.validate import parse_fields
    from siemsim.formats.winxml import render_sysmon
    from siemsim.world.build import build_world
    from datetime import date
    from zoneinfo import ZoneInfo

    world = build_world(1234, date(2026, 12, 1))
    host, t = world.host("LAW-WS003"), datetime(2026, 12, 9, 14, tzinfo=UTC)
    dns = {"ProcessGuid": "{00000000-0000-0000-0000-000000000000}", "ProcessId": "4", "QueryName": "a.example",
           "QueryResults": "::ffff:203.0.113.7;", "Image": r"C:\x.exe", "User": "LAW\\x"}
    late, early = (render_sysmon(t + timedelta(milliseconds=ms), host, 22, record, dns) for ms, record in ((30, 7), (10, 8)))
    other = render_sysmon(t, world.host("LAW-WS004"), 22, 3, dns)
    firewall = render_fortigate(t, world.client("law"), ZoneInfo("America/Chicago"), "traffic", {
        "subtype": "forward", "srcip": host.ip, "dstip": "203.0.113.7"})
    groups = [EventGroup((late,)), EventGroup((other, firewall)), EventGroup((early,))]
    fixed = renumber(groups)
    record = {e.time: int(parse_fields(e)["EventRecordID"]) for g in fixed for e in g.events if e.host == host.name}
    assert record == {early.time: 7, late.time: 8}
    assert fixed[1] is groups[1] and renumber(fixed) == fixed
