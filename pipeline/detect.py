"""The four detection rules.

Each rule reads rows already sorted by its key (IP address or user) and then by
time, so it runs in one pass and keeps only the last 10 minutes in memory.
"""
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta
from itertools import groupby
from math import asin, cos, radians, sin, sqrt
from typing import Any, NamedTuple

WINDOW = timedelta(minutes=10)
BRUTE_FORCE_FAILURES = 20
COMPROMISE_FAILURES = 10
SCAN_PORTS = 50
TRAVEL_KM = 500  # ignores small errors in IP-based locations
TRAVEL_KM_PER_HOUR = 900  # about airliner speed


class Row(NamedTuple):
    time: datetime
    src_ip: str
    username: str | None = None
    success: bool | None = None
    lat: float | None = None
    lon: float | None = None
    dst_port: int | None = None


class Alert(NamedTuple):
    rule: str
    severity: str
    entity: str
    first_seen: datetime
    last_seen: datetime
    count: int
    details: str


def brute_force(rows: Iterable[Row]) -> Iterator[Alert]:
    # Numbering the failures makes each one count separately.
    failures = ((i, row) for i, row in enumerate(rows) if row.success is False)
    for ip, first, last, count in _bursts(failures, BRUTE_FORCE_FAILURES):
        yield Alert("brute_force", "medium", ip, first, last, count, f"{count} failed logins")


def port_scan(rows: Iterable[Row]) -> Iterator[Alert]:
    probes = ((row.dst_port, row) for row in rows if row.dst_port is not None)
    for ip, first, last, count in _bursts(probes, SCAN_PORTS):
        yield Alert("port_scan", "medium", ip, first, last, count, f"tried {count} different ports")


def _bursts(
    items: Iterable[tuple[Any, Row]], threshold: int
) -> Iterator[tuple[str, datetime, datetime, int]]:
    """Find IPs with `threshold` different values inside WINDOW; one result per attack."""
    for ip, group in groupby(items, key=lambda item: item[1].src_ip):
        window: deque[tuple[datetime, Any]] = deque()
        in_window: Counter = Counter()
        first = last = None
        seen: set = set()  # values that belong to the current attack
        pending: set = set()  # values since the attack last crossed the threshold
        for value, row in group:
            window.append((row.time, value))
            in_window[value] += 1
            while window[0][0] < row.time - WINDOW:
                _, old = window.popleft()
                in_window[old] -= 1
                if not in_window[old]:
                    del in_window[old]

            if last is not None and row.time - last > WINDOW:
                yield ip, first, last, len(seen)
                first = last = None
            if last is not None:
                pending.add(value)
            if len(in_window) >= threshold:
                if last is None:
                    first, seen, pending = window[0][0], set(in_window), set()
                seen |= pending
                pending.clear()
                last = row.time
        if last is not None:
            yield ip, first, last, len(seen)


def compromised_login(rows: Iterable[Row]) -> Iterator[Alert]:
    for ip, group in groupby(rows, key=lambda row: row.src_ip):
        failures: deque[datetime] = deque()
        for row in group:
            while failures and failures[0] < row.time - WINDOW:
                failures.popleft()
            if row.success is False:
                failures.append(row.time)
            elif row.success and len(failures) >= COMPROMISE_FAILURES:
                count = len(failures)
                yield Alert("compromised_login", "high", ip, failures[0], row.time, count,
                            f"{count} failed logins in 10 minutes, then success as {row.username}")
                failures.clear()


def impossible_travel(rows: Iterable[Row]) -> Iterator[Alert]:
    located = (row for row in rows if row.success and row.lat is not None)
    for user, group in groupby(located, key=lambda row: row.username):
        previous = None
        for row in group:
            if previous is not None:
                km = distance_km(previous, row)
                hours = (row.time - previous.time).total_seconds() / 3600
                if km >= TRAVEL_KM and km > TRAVEL_KM_PER_HOUR * hours:
                    yield Alert("impossible_travel", "high", user, previous.time, row.time, 2,
                                f"{km:,.0f} km apart in {hours * 60:.0f} minutes "
                                f"({previous.src_ip}, then {row.src_ip})")
            previous = row


def distance_km(a: Row, b: Row) -> float:
    lat1, lon1, lat2, lon2 = map(radians, (a.lat, a.lon, b.lat, b.lon))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(min(1.0, sqrt(h)))
