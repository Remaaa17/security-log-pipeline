# Security log pipeline: design

**Status:** approved in conversation on 2026-12-24.

## Intent
A small security log pipeline that runs end to end on one laptop. The owner has
not said who the audience is, so effort is balanced between data engineering,
detection and presentation.

## Goals
- `python scripts/setup_project.py` starts the database and dashboard in Docker.
- `python -m pipeline run` loads logs, detects attacks and prints a scorecard.
- A generator makes logins, web requests and firewall events with known attacks hidden inside.
- Invalid records go to a separate table with the reason. Nothing disappears silently.
- Running the pipeline twice never creates duplicates.
- Streamlit dashboard: totals, events per hour, alerts, rejected records, scorecard.

## Detection rules (all windows are 10 minutes)
| Rule | Fires when | Severity |
|---|---|---|
| brute_force | 20+ failed logins from one IP | medium |
| compromised_login | a success after 10+ failures from the same IP | high |
| port_scan | one IP tries 50+ different ports | medium |
| impossible_travel | one user's consecutive logins are 500+ km apart and need 900+ km/h | high |

## Non-goals
Kafka, Spark, Airflow, live streaming, user accounts, alert emails.
**Anti-goal:** a scorecard that looks perfect because the test data was made easy.
The sample data therefore includes a slow attack the rules miss and a harmless
VPN user they wrongly flag.

## Constraints
Python 3.14 on Windows, little free memory, port 5432 already taken (use 5433).
Both ports listen on 127.0.0.1 only. The database password is generated into `.env`.

## Approaches
1. **Python rules over an ordered database stream (chosen).** Linear time, and testable without a database.
2. SQL-only rules. Distinct ports in a sliding window need a slow self-join in PostgreSQL.
3. Kafka and Spark. Far more moving parts than this amount of data needs.

## Builder's calls
- Raw lines are identified by SHA-256, so exact repeats are skipped and counted.
- Alerts and the hourly summary are rebuilt on every run, so late logs are handled correctly.
- Dashboard packages are installed only in its Docker image.
