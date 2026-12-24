# Security log pipeline

Loads security logs, checks them, stores them in PostgreSQL, detects attacks and
shows the results on a dashboard. Everything runs on your own computer.

```
JSON log files -> check -> PostgreSQL -> detection rules -> dashboard
                    \-> rejected records, with the reason
```

## Start

You need Python 3.12 or newer, and Docker Desktop running. In PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scripts/setup_project.py
.venv\Scripts\python -m pipeline run
```

Then open http://localhost:8501.

## Everyday commands

| Command | What it does |
|---|---|
| `.venv\Scripts\python -m pipeline generate --date 2026-12-22` | Make sample logs for another day |
| `.venv\Scripts\python -m pipeline run` | Load everything in `data/raw` and detect attacks |
| `.venv\Scripts\python -m pytest` | Run the tests (database tests need Docker) |
| `docker compose exec dashboard python test_app.py` | Test the dashboard, after a `run` |
| `docker compose stop` | Stop it and keep the data |

Running the pipeline twice is safe: lines it has already seen are skipped.

## Detection rules

Each looks at a sliding 10-minute window. The limits are at the top of `pipeline/detect.py`.

| Rule | Fires when |
|---|---|
| Brute force | 20 or more failed logins from one IP address |
| Compromised login | A success after 10 or more failures from the same IP address |
| Port scan | One IP address tries 50 or more different ports |
| Impossible travel | A user's consecutive logins are 500+ km apart and would need 900+ km/h |

The sample logs contain known attacks, so the scorecard can show what was caught.
Two weaknesses are included on purpose: a slow password attack that the rules
**miss**, and a harmless VPN user who is **wrongly flagged**.

## Using your own logs

Put `.jsonl` files in `data/raw`, one JSON object per line. Every record needs
`event_id` (a UUID), `ts` (with a time zone), `src_ip` and `type`, plus:

| `type` | Other fields |
|---|---|
| `login` | `user`, `success`, and optionally `country`, `lat`, `lon` |
| `web` | `method`, `path`, `status` |
| `firewall` | `dst_ip`, `dst_port`, `action` (`allow` or `deny`) |

Log files and `.env` (the database password) are ignored by Git.

## Limits

- Each run rebuilds all alerts from all stored events, so runs get slower as data grows.
- It works on files, not live streams.
- The dashboard has no login. It is only reachable from this computer.

## If something goes wrong

- **Setup stops with `ResolutionImpossible` or a download error:** the connection dropped
  while Docker was fetching packages. Run the setup script again.
- **Docker is not running:** start Docker Desktop, then run the setup script again.
