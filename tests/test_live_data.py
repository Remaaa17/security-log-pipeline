import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

import live_data

NOW = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)


def web(mode, count=300):
    rng = random.Random(7)
    return [live_data.make_web_event(mode, NOW, rng) for _ in range(count)]


def failed(events):
    return Counter(e["client_ip"] for e in events if e["path"] == "/login" and e["status"] == 401)


def missing_pages(events):
    pages = defaultdict(set)
    for e in events:
        if e["status"] == 404:
            pages[e["client_ip"]].add(e["path"])
    return pages


def test_bruteforce_fails_many_logins_from_one_address():
    assert failed(web("bruteforce"))["203.0.113.50"] >= 5


def test_scan_hits_many_missing_pages():
    assert len(missing_pages(web("scan"))["198.51.100.23"]) >= 20


def test_normal_traffic_stays_below_both_alert_limits():
    events = web("normal", 1500)
    assert max(failed(events).values(), default=0) < 5
    assert max((len(p) for p in missing_pages(events).values()), default=0) < 20


def test_the_same_attacker_also_fails_staff_logins():
    rng = random.Random(7)
    events = [live_data.make_login_event("bruteforce", NOW, rng) for _ in range(100)]
    assert sum(e["src_ip"] == "203.0.113.50" and not e["success"] for e in events) >= 5


def test_normal_staff_logins_stay_below_the_limit():
    rng = random.Random(7)
    events = [live_data.make_login_event("normal", NOW, rng) for _ in range(500)]
    fails = Counter(e["src_ip"] for e in events if not e["success"])
    assert max(fails.values(), default=0) < 5


def test_ids_are_unique_and_time_is_utc():
    events = web("normal")
    assert len({e["event_id"] for e in events}) == len(events)
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", e["time"]) for e in events)
