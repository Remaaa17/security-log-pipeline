"""Everything that touches PostgreSQL."""
import hashlib
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from itertools import batched
from pathlib import Path
from typing import NamedTuple

import psycopg
from psycopg.rows import namedtuple_row

from pipeline import detect
from pipeline.clean import BadRecord, Event, parse_line

ROOT = Path(__file__).parent.parent
BATCH = 5000
LOCK = 7_301_944  # any fixed number: stops two runs from loading at the same time


class NotSetUp(RuntimeError):
    pass


class LoadResult(NamedTuple):
    lines: int
    accepted: int
    rejected: int
    duplicates: int


def settings() -> dict:
    env_file = ROOT / ".env"
    if not env_file.exists():
        raise NotSetUp("no .env file yet: run python scripts/setup_project.py")
    values = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line)
    return {
        "host": "127.0.0.1",
        "port": int(values["POSTGRES_PORT"]),
        "user": "pipeline",
        "password": values["POSTGRES_PASSWORD"],
        "dbname": "security_logs",
        "connect_timeout": 5,
    }


def connect(dbname: str = "security_logs") -> psycopg.Connection:
    conn = psycopg.connect(**settings() | {"dbname": dbname}, autocommit=True, options="-c timezone=UTC")
    conn.execute((Path(__file__).parent / "schema.sql").read_text())
    return conn


def load_file(conn: psycopg.Connection, path: Path) -> LoadResult:
    """Load one file completely or not at all."""
    lines = accepted = rejected = 0
    now = datetime.now(timezone.utc)
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        cur.execute("CREATE TEMP TABLE stage (LIKE raw_logs INCLUDING DEFAULTS) ON COMMIT DROP")
        for batch in batched(_read(path), BATCH):
            lines += len(batch)
            events, bad = _check(cur, _store_raw(cur, path.name, batch), now)
            _copy(cur, "events", ("line_hash", *Event._fields), events)
            _copy(cur, "rejected_logs", ("line_hash", "reason"), bad)
            accepted += len(events)
            rejected += len(bad)
    return LoadResult(lines, accepted, rejected, lines - accepted - rejected)


def _read(path: Path) -> Iterator[tuple[int, str]]:
    # Unreadable bytes are kept as \xNN text, so the line is stored and then rejected.
    with open(path, encoding="utf-8", errors="backslashreplace", newline="\n") as file:
        for number, line in enumerate(file, 1):
            line = line.strip("\r\n").replace("\x00", "\\x00")
            if line.strip():
                yield number, line


def _store_raw(cur: psycopg.Cursor, name: str, batch: Iterable[tuple[int, str]]) -> list[tuple[bytes, str]]:
    """Save the raw lines and return only those not seen before."""
    hashed = {}
    for number, line in batch:
        hashed.setdefault(hashlib.sha256(line.encode()).digest(), (number, line))
    cur.execute("TRUNCATE stage")
    _copy(cur, "stage", ("line_hash", "source_file", "line_no", "content"),
          [(key, name, number, line) for key, (number, line) in hashed.items()])
    cur.execute("INSERT INTO raw_logs SELECT * FROM stage ON CONFLICT DO NOTHING RETURNING line_hash")
    return [(key, hashed[key][1]) for (key,) in cur.fetchall()]


def _check(cur: psycopg.Cursor, new_lines: list[tuple[bytes, str]], now: datetime) -> tuple[list, list]:
    parsed, bad = [], []
    for key, line in new_lines:
        try:
            parsed.append((key, parse_line(line, now)))
        except BadRecord as error:
            bad.append((key, str(error)))
    cur.execute("SELECT event_id::text FROM events WHERE event_id = ANY(%s::uuid[])",
                ([event.event_id for _, event in parsed],))
    used = {event_id for (event_id,) in cur.fetchall()}
    events = []
    for key, event in parsed:
        if event.event_id in used:
            bad.append((key, "event_id was already used by a different record"))
        else:
            used.add(event.event_id)
            events.append((key, *event))
    return events, bad


def _copy(cur: psycopg.Cursor, table: str, columns: tuple[str, ...], rows: list[tuple]) -> None:
    # Table and column names are constants in this file, never user input.
    with cur.copy(f"COPY {table} ({', '.join(columns)}) FROM STDIN") as copy:
        for row in rows:
            copy.write_row(row)


def load_attacks(conn: psycopg.Connection, attacks: list[dict]) -> None:
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO known_attacks VALUES (%(rule)s, %(entity)s, %(starts_at)s, %(ends_at)s, %(note)s) "
            "ON CONFLICT DO NOTHING", attacks)


def rebuild_results(conn: psycopg.Connection) -> int:
    """Recalculate the summary and alerts from all events. Returns the number of alerts."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        cur.execute("DELETE FROM hourly_summary")
        cur.execute("""
            INSERT INTO hourly_summary
            SELECT date_trunc('hour', event_time), event_type, count(*),
                   count(*) FILTER (WHERE success = false)
            FROM events GROUP BY 1, 2""")
        cur.execute("DELETE FROM alerts")
        total = 0
        for rule, event_type, key in (
            (detect.brute_force, "login", "src_ip"),
            (detect.compromised_login, "login", "src_ip"),
            (detect.port_scan, "firewall", "src_ip"),
            (detect.impossible_travel, "login", "username"),
        ):
            alerts = list(rule(_stream(conn, event_type, key)))
            _copy(cur, "alerts", detect.Alert._fields, alerts)
            total += len(alerts)
    return total


def _stream(conn: psycopg.Connection, event_type: str, key: str) -> Iterator[detect.Row]:
    # A named cursor fetches in chunks instead of loading every event into memory.
    with conn.cursor(name="events_stream") as cur:
        cur.itersize = BATCH
        cur.execute(
            "SELECT event_time, host(src_ip), username, success, lat, lon, dst_port "
            f"FROM events WHERE event_type = %s ORDER BY {key}, event_time, event_id", (event_type,))
        for row in cur:
            yield detect.Row(*row)


def scorecard(conn: psycopg.Connection) -> list:
    return conn.cursor(row_factory=namedtuple_row).execute("SELECT * FROM scorecard ORDER BY rule").fetchall()
