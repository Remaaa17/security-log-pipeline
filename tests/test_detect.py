from datetime import datetime, timedelta, timezone

from pipeline.detect import Row, brute_force, compromised_login, impossible_travel, port_scan

T0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)
CAIRO = (30.04, 31.24)
ALEXANDRIA = (31.20, 29.92)
TOKYO = (35.68, 139.69)


def login(seconds, success=False, ip="203.0.113.8", user="mona", place=(None, None)):
    return Row(T0 + timedelta(seconds=seconds), ip, username=user, success=success, lat=place[0], lon=place[1])


def probe(seconds, port, ip="198.51.100.4"):
    return Row(T0 + timedelta(seconds=seconds), ip, dst_port=port)


def test_brute_force_threshold():
    assert list(brute_force([login(i) for i in range(19)])) == []
    [alert] = brute_force([login(i) for i in range(20)])
    assert (alert.entity, alert.severity, alert.count) == ("203.0.113.8", "medium", 20)
    assert alert.first_seen == T0


def test_brute_force_crossing_a_clock_boundary():
    # 10:09:50 onwards: fixed 10-minute buckets would split this burst in half.
    assert len(list(brute_force([login(590 + i) for i in range(20)]))) == 1


def test_slow_failures_do_not_fire():
    assert list(brute_force([login(i * 60) for i in range(200)])) == []


def test_long_attack_is_one_alert():
    [alert] = brute_force([login(i * 10) for i in range(360)])
    assert alert.count == 360
    assert alert.last_seen == T0 + timedelta(seconds=3590)


def test_separate_attacks_and_ips_are_separate_alerts():
    rows = [login(i) for i in range(20)] + [login(7200 + i) for i in range(20)]
    rows += [login(i, ip="203.0.113.9") for i in range(20)]
    assert len(list(brute_force(rows))) == 3


def test_failures_from_different_ips_are_not_added_together():
    rows = [login(i) for i in range(15)] + [login(20 + i, ip="203.0.113.9") for i in range(15)]
    assert list(brute_force(rows)) == []


def test_successes_are_not_failures():
    assert list(brute_force([login(i, success=True) for i in range(50)])) == []


def test_compromised_login():
    [alert] = compromised_login([login(i) for i in range(10)] + [login(11, True), login(12, True)])
    assert (alert.entity, alert.severity, alert.count) == ("203.0.113.8", "high", 10)
    assert "mona" in alert.details


def test_compromise_needs_enough_recent_failures():
    assert list(compromised_login([login(i) for i in range(9)] + [login(10, True)])) == []
    assert list(compromised_login([login(i) for i in range(10)] + [login(3600, True)])) == []


def test_port_scan_counts_different_ports():
    assert list(port_scan([probe(i, 443) for i in range(500)])) == []
    assert list(port_scan([probe(i, i + 1) for i in range(49)])) == []
    [alert] = port_scan([probe(i, i + 1) for i in range(210)])
    assert (alert.entity, alert.count) == ("198.51.100.4", 210)


def test_impossible_travel():
    [alert] = impossible_travel([login(0, True, place=CAIRO), login(2400, True, place=TOKYO)])
    assert (alert.entity, alert.severity) == ("mona", "high")


def test_travel_at_the_same_instant():
    assert len(list(impossible_travel([login(0, True, place=CAIRO), login(0, True, place=TOKYO)]))) == 1


def test_possible_travel_is_ignored():
    rows = [login(0, True, place=CAIRO), login(60, True, place=ALEXANDRIA)]  # under 500 km
    rows += [login(86400, True, place=TOKYO)]  # a day later
    assert list(impossible_travel(rows)) == []


def test_travel_ignores_failures_unknown_places_and_other_users():
    rows = [login(0, True, place=CAIRO), login(5, False, place=TOKYO), login(6, True)]
    rows += [login(10, True, user="omar", place=TOKYO)]
    assert list(impossible_travel(rows)) == []
