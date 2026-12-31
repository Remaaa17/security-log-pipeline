"""Show what waits at the two sources that have no web page: the files and the database."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUERIES = (
    ("SOURCE 3: PostgreSQL, the newest staff logins", "SELECT id, time, username, src_ip, dest_ip, result FROM login_feed ORDER BY id DESC LIMIT 6"),
    ("The table that gives names to computers", "SELECT * FROM assets ORDER BY ip"),
)


def file_table(folder: Path) -> str:
    lines = [f"{'file':<26}{'records':>9}{'size':>9}"]
    for path in sorted(folder.glob("*.json")):
        with path.open("rb") as handle:
            count = sum(1 for _ in handle)
        lines.append(f"{path.name:<26}{count:>9,}{path.stat().st_size / 1e6:>6.1f} MB")
    return "\n".join(lines)


def first_record(folder: Path, name="iis-*.json", width=60) -> str:
    path = next(iter(sorted(folder.glob(name))), None)
    if path is None:
        return "No files yet. Run load_attack_logs.cmd first."
    with path.open(encoding="utf-8") as handle:
        record = json.loads(handle.readline())
    return "\n".join(f"  {key}: {str(value)[:width]}" for key, value in record.items())


def query(sql: str) -> str:
    done = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "psql", "-U", "staff", "-d", "staff", "-P", "footer=off", "-c", sql],
                          cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        raise SystemExit("The database did not answer. Is Docker running? Run start.cmd first.\n" + done.stderr[-300:])
    return done.stdout.rstrip()


def main():
    ready = ROOT / "data" / "ready"
    parts = ["SOURCE 1: files with real attack logs", file_table(ready), "\nOne record from the web server file", first_record(ready)]
    for title, sql in QUERIES:
        parts += ["\n" + title, query(sql)]
    text = "\n".join(parts)
    print(text)
    (ROOT / "data" / "last_sources.txt").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
