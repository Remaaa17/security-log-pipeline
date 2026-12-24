"""python -m pipeline generate   make a day of sample logs
python -m pipeline run        load all logs, detect attacks, show results"""
import argparse
import json
import sys
from datetime import date, datetime, timedelta, timezone

import psycopg

from pipeline import db
from pipeline.generator import generate

RAW = db.ROOT / "data" / "raw"
TRUTH = db.ROOT / "data" / "ground_truth"


def make_logs(day: date, events: int, seed: int) -> None:
    lines, attacks = generate(day, events, seed)
    RAW.mkdir(parents=True, exist_ok=True)
    TRUTH.mkdir(parents=True, exist_ok=True)
    (RAW / f"sample-{day}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (TRUTH / f"sample-{day}.json").write_text(json.dumps(attacks, indent=2), encoding="utf-8")
    print(f"Wrote {len(lines):,} log lines to data/raw/sample-{day}.jsonl")


def run() -> None:
    files = sorted(RAW.glob("*.jsonl"))
    if not files:
        sys.exit("No logs in data/raw. Make some with: python -m pipeline generate")
    with db.connect() as conn:
        for path in files:
            r = db.load_file(conn, path)
            print(f"{path.name}: {r.accepted:,} loaded, {r.rejected:,} rejected, {r.duplicates:,} already seen")
        for path in sorted(TRUTH.glob("*.json")):
            db.load_attacks(conn, json.loads(path.read_text(encoding="utf-8")))
        print(f"\n{db.rebuild_results(conn)} alerts in total")
        scores = db.scorecard(conn)
        if scores:
            print(f"\n{'Known attacks':<20}{'hidden':>8}{'caught':>8}{'missed':>8}{'false alarms':>14}")
            for s in scores:
                print(f"{s.rule:<20}{s.attacks:>8}{s.caught:>8}{s.missed:>8}{s.false_alarms:>14}")
    print("\nDashboard: http://localhost:8501")


def positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise ValueError
    return value


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m pipeline", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate")
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    gen.add_argument("--date", type=date.fromisoformat, default=yesterday, help="day to make, YYYY-MM-DD")
    gen.add_argument("--events", type=positive, default=50_000, help="normal events, before attacks are added")
    gen.add_argument("--seed", type=int, default=1, help="same seed, same logs")
    commands.add_parser("run")
    args = parser.parse_args()

    if args.command == "generate":
        make_logs(args.date, args.events, args.seed)
        return
    try:
        run()
    except db.NotSetUp as error:
        sys.exit(str(error))
    except psycopg.OperationalError as error:
        sys.exit(f"Problem with the database: {error}\nIs Docker running? Try: python scripts/setup_project.py")


if __name__ == "__main__":
    main()
