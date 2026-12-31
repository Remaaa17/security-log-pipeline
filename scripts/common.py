"""Small helpers shared by the scripts."""
import json
from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
SENT_FILE = ROOT / "data" / "sent.json"


def settings() -> dict:
    env = dotenv_values(ROOT / ".env")
    if not env:
        raise SystemExit("No .env file. Run: python scripts/setup_project.py")
    return env


def format_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def read_sent() -> dict:
    return json.loads(SENT_FILE.read_text()) if SENT_FILE.exists() else {}


def add_sent(**counts: int):
    """Remember how many records were sent, so check_counts.py can compare them with Splunk."""
    total = read_sent()
    for source, count in counts.items():
        total[source] = total.get(source, 0) + count
    SENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    SENT_FILE.write_text(json.dumps(total))
