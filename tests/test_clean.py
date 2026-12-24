import json
from datetime import datetime, timezone

import pytest

from pipeline.clean import BadRecord, parse_line

NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
BASE = {"event_id": ID, "ts": "2026-12-23T10:00:00Z", "src_ip": "203.0.113.8"}
LOGIN = BASE | {"type": "login", "user": "mona", "success": True, "country": "EG", "lat": 30.0, "lon": 31.2}
WEB = BASE | {"type": "web", "method": "GET", "path": "/", "status": 200}
FIREWALL = BASE | {"type": "firewall", "dst_ip": "10.0.0.5", "dst_port": 443, "action": "allow"}


@pytest.mark.parametrize("record", [LOGIN, WEB, FIREWALL])
def test_valid_records(record):
    event = parse_line(json.dumps(record), NOW)
    assert event.event_type == record["type"]
    assert event.src_ip == "203.0.113.8"


def test_time_is_converted_to_utc():
    event = parse_line(json.dumps(WEB | {"ts": "2026-12-23T12:00:00+02:00"}), NOW)
    assert event.event_time == datetime(2026, 12, 23, 10, tzinfo=timezone.utc)


def test_login_without_location_is_valid():
    record = {k: v for k, v in LOGIN.items() if k not in ("country", "lat", "lon")}
    assert parse_line(json.dumps(record), NOW).lat is None


@pytest.mark.parametrize(
    "record, reason",
    [
        (WEB | {"src_ip": "999.1.1.1"}, "src_ip"),
        (WEB | {"src_ip": 16909060}, "src_ip"),
        (WEB | {"src_ip": "fe80::1%eth0"}, "src_ip"),
        (WEB | {"ts": "yesterday"}, "ts"),
        (WEB | {"ts": "2026-12-23T10:00:00"}, "time zone"),
        (WEB | {"ts": "0001-01-01T00:00:00+05:00"}, "ts"),
        (WEB | {"ts": "2027-06-01T00:00:00Z"}, "future"),
        (WEB | {"event_id": "abc"}, "event_id"),
        (WEB | {"type": "dns"}, "type"),
        (WEB | {"type": ["web"]}, "type"),
        (WEB | {"status": 99}, "status"),
        (WEB | {"path": "/a\x00b"}, "path"),
        (WEB | {"path": "/\ud800"}, "path"),
        (FIREWALL | {"dst_port": 70000}, "dst_port"),
        (FIREWALL | {"dst_port": True}, "dst_port"),
        (FIREWALL | {"action": "maybe"}, "action"),
        (LOGIN | {"success": "yes"}, "success"),
        (LOGIN | {"user": " "}, "user"),
        (LOGIN | {"lat": 91}, "lat"),
        (LOGIN | {"lat": float("nan")}, "lat"),
        (LOGIN | {"lon": None}, "lat and lon"),
        ([1, 2], "object"),
    ],
)
def test_invalid_records_say_why(record, reason):
    with pytest.raises(BadRecord, match=reason):
        parse_line(json.dumps(record), NOW)


@pytest.mark.parametrize("line", ['{"event_id": "7c9', "not json", "[" * 200_000])
def test_broken_json(line):
    with pytest.raises(BadRecord, match="JSON"):
        parse_line(line, NOW)


def test_missing_field():
    record = {k: v for k, v in WEB.items() if k != "src_ip"}
    with pytest.raises(BadRecord, match="src_ip"):
        parse_line(json.dumps(record), NOW)
