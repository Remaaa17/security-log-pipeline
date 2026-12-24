from datetime import date, datetime, timedelta, timezone

from pipeline.clean import BadRecord, parse_line
from pipeline.generator import generate

DAY = date(2026, 12, 23)
START = datetime(2026, 12, 23, tzinfo=timezone.utc)


def test_same_seed_gives_same_logs():
    assert generate(DAY, 2000, seed=1) == generate(DAY, 2000, seed=1)
    assert generate(DAY, 2000, seed=1)[0] != generate(DAY, 2000, seed=2)[0]


def test_mix_of_good_and_bad_records_within_the_day():
    lines, attacks = generate(DAY, 5000, seed=1)
    good, bad = [], 0
    for line in lines:
        try:
            good.append(parse_line(line, START + timedelta(days=1)))
        except BadRecord:
            bad += 1
    assert 0 < bad < len(lines) * 0.02
    assert len(good) >= 5000
    assert {e.event_type for e in good} == {"login", "web", "firewall"}
    assert all(START <= e.event_time < START + timedelta(days=1) for e in good)
    assert {a["rule"] for a in attacks} == {"brute_force", "compromised_login", "port_scan", "impossible_travel"}
