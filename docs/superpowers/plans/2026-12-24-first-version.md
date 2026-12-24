# First version implementation plan

**Goal:** the pipeline in the spec, working end to end.
**Architecture:** JSON lines files -> validation -> PostgreSQL -> Python rules -> Streamlit.
**Tech stack:** Python, psycopg 3, PostgreSQL 16, Streamlit, Docker Compose, pytest.
**Spec:** `docs/superpowers/specs/2026-12-24-security-log-pipeline-design.md`

## Review focus
1. Malformed input (bad UTF-8, NUL characters, `true` as a port): rejected, never a crash.
2. Same event ID with different content: the second is rejected with a reason.
3. Failures split across the edge of a clock window: still detected.
4. Attack continuing for an hour: one alert, not hundreds.
5. Dashboard opened before the first run: a helpful message, not an error.

## Tasks (tests first in each)
- [x] 1. `pipeline/clean.py`: `parse_line(line, now) -> Event`, raises `BadRecord(reason)`. `tests/test_clean.py`
- [x] 2. `pipeline/generator.py`: `generate(day, events, seed) -> (lines, attacks)`. `tests/test_generator.py`
- [x] 3. `pipeline/detect.py`: `brute_force`, `compromised_login`, `port_scan`, `impossible_travel`, each `(rows) -> Iterator[Alert]`. `tests/test_detect.py`
- [x] 4. `pipeline/db.py`, `schema.sql`: `load_file`, `load_attacks`, `rebuild_results`, `scorecard`. `tests/test_db.py` uses a separate `security_logs_test` database.
- [x] 5. `pipeline/__main__.py`, `scripts/setup_project.py`, `compose.yaml`: the two commands.
- [x] 6. `dashboard/app.py`: page plus `dashboard/test_app.py`, run inside its container.
- [x] 7. Run twice for real, compare counts, look at the page, write `README.md`.
