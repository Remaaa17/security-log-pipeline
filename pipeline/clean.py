"""Turn one raw log line into a checked Event, or say exactly why it is bad."""
import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import NamedTuple


class BadRecord(ValueError):
    pass


class Event(NamedTuple):
    event_id: str
    event_time: datetime
    event_type: str
    src_ip: str
    username: str | None = None
    success: bool | None = None
    country: str | None = None
    lat: float | None = None
    lon: float | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    action: str | None = None


def parse_line(line: str, now: datetime) -> Event:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        raise BadRecord("not valid JSON") from None
    if not isinstance(record, dict):
        raise BadRecord("not a JSON object")

    event_type = _text(record, "type")
    if event_type == "login":
        extra = _login(record)
    elif event_type == "web":
        extra = {
            "method": _text(record, "method"),
            "path": _text(record, "path"),
            "status": _integer(record, "status", 100, 599),
        }
    elif event_type == "firewall":
        extra = {
            "dst_ip": _ip(record, "dst_ip"),
            "dst_port": _integer(record, "dst_port", 0, 65535),
            "action": _text(record, "action"),
        }
        if extra["action"] not in ("allow", "deny"):
            raise BadRecord("action must be allow or deny")
    else:
        raise BadRecord("unknown type")

    return Event(_event_id(record), _time(record, now), event_type, _ip(record, "src_ip"), **extra)


def _login(record: dict) -> dict:
    success = record.get("success")
    if not isinstance(success, bool):
        raise BadRecord("success must be true or false")
    lat, lon = _coordinate(record, "lat", 90), _coordinate(record, "lon", 180)
    if (lat is None) != (lon is None):
        raise BadRecord("lat and lon must be given together")
    country = None if record.get("country") is None else _text(record, "country")
    return {"username": _text(record, "user"), "success": success, "country": country, "lat": lat, "lon": lon}


def _text(record: dict, name: str) -> str:
    value = record.get(name)
    if not isinstance(value, str) or not value.strip():
        raise BadRecord(f"{name} is missing or not text")
    # PostgreSQL text cannot hold NUL characters or half of a surrogate pair.
    if "\x00" in value or any("\ud800" <= c <= "\udfff" for c in value):
        raise BadRecord(f"{name} contains invalid characters")
    return value


def _integer(record: dict, name: str, low: int, high: int) -> int:
    value = record.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise BadRecord(f"{name} must be a whole number from {low} to {high}")
    return value


def _coordinate(record: dict, name: str, limit: int) -> float | None:
    value = record.get(name)
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not -limit <= value <= limit:
        raise BadRecord(f"{name} must be a number from -{limit} to {limit}")
    return float(value)


def _ip(record: dict, name: str) -> str:
    value = _text(record, name)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise BadRecord(f"{name} is not an IP address") from None
    if "%" in value:  # PostgreSQL inet has no zone IDs
        raise BadRecord(f"{name} must not have a zone ID")
    return str(address)


def _event_id(record: dict) -> str:
    try:
        return str(uuid.UUID(_text(record, "event_id")))
    except ValueError:
        raise BadRecord("event_id is missing or not a UUID") from None


def _time(record: dict, now: datetime) -> datetime:
    try:
        value = datetime.fromisoformat(_text(record, "ts"))
        if value.tzinfo is None:
            raise BadRecord("ts has no time zone")
        value = value.astimezone(timezone.utc)
    except BadRecord:
        raise
    except (ValueError, OverflowError):
        raise BadRecord("ts is not a valid date and time") from None
    if value > now + timedelta(days=1):
        raise BadRecord("ts is in the future")
    return value
