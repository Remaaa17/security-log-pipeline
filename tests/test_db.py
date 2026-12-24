"""These need the database: run `python scripts/setup_project.py` first."""
import json
from datetime import date

import psycopg
import pytest
from psycopg import sql

from pipeline import db
from pipeline.generator import generate

TEST_DB = "security_logs_test"
ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
WEB = {"event_id": ID, "ts": "2026-12-23T10:00:00Z", "src_ip": "203.0.113.8",
       "type": "web", "method": "GET", "path": "/", "status": 200}


@pytest.fixture
def conn():
    try:
        admin = psycopg.connect(**db.settings(), autocommit=True)
    except (psycopg.OperationalError, db.NotSetUp) as error:
        pytest.skip(f"database is not running: {error}")
    with admin:
        admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(TEST_DB)))
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(TEST_DB)))
        connection = db.connect(TEST_DB)
        try:
            yield connection
        finally:
            connection.close()
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(TEST_DB)))


def write(path, *lines):
    path.write_bytes(b"\n".join(l if isinstance(l, bytes) else l.encode() for l in lines))
    return path


def count(conn, table):
    return conn.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))).fetchone()[0]


def test_every_line_is_accounted_for_and_reruns_add_nothing(conn, tmp_path):
    lines, attacks = generate(date(2026, 12, 23), 3000, seed=1)
    path = write(tmp_path / "a.jsonl", *lines)
    first = db.load_file(conn, path)
    assert first.lines == len(lines) == first.accepted + first.rejected + first.duplicates
    assert count(conn, "raw_logs") == first.accepted + first.rejected
    db.load_attacks(conn, attacks)
    db.rebuild_results(conn)
    tables = ["raw_logs", "events", "rejected_logs", "alerts", "hourly_summary", "known_attacks"]
    before = [count(conn, t) for t in tables]
    assert all(before)

    again = db.load_file(conn, path)
    db.load_attacks(conn, attacks)
    db.rebuild_results(conn)
    assert (again.accepted, again.rejected, again.duplicates) == (0, 0, len(lines))
    assert [count(conn, t) for t in tables] == before


def test_reused_event_id_is_rejected_within_and_across_files(conn, tmp_path):
    a, b, c = (json.dumps(WEB | {"path": p}) for p in ("/1", "/2", "/3"))
    assert db.load_file(conn, write(tmp_path / "a.jsonl", a, b)).rejected == 1
    assert db.load_file(conn, write(tmp_path / "b.jsonl", c)).rejected == 1
    reasons = conn.execute("SELECT DISTINCT reason FROM rejected_logs").fetchall()
    assert len(reasons) == 1 and "event_id" in reasons[0][0]


def test_unreadable_bytes_are_stored_and_rejected(conn, tmp_path):
    result = db.load_file(conn, write(tmp_path / "a.jsonl", b"\xff\xfe\x00bad", b"", json.dumps(WEB)))
    assert (result.lines, result.accepted, result.rejected) == (2, 1, 1)


def test_scorecard_counts_caught_missed_and_false_alarms(conn, tmp_path):
    lines, attacks = generate(date(2026, 12, 23), 3000, seed=1)
    db.load_file(conn, write(tmp_path / "a.jsonl", *lines))
    db.load_attacks(conn, attacks)
    db.rebuild_results(conn)
    scores = {s.rule: s for s in db.scorecard(conn)}
    assert scores["port_scan"].missed == 0 and scores["port_scan"].false_alarms == 0
    assert scores["compromised_login"].missed == 0
    assert scores["brute_force"].missed == 1  # the deliberately slow attack
    assert scores["impossible_travel"].caught == scores["impossible_travel"].attacks
    assert scores["impossible_travel"].false_alarms >= 1  # the VPN user
