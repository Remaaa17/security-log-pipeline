"""Downloads four BOTS v1 log types and keeps only the day of the website attack.

BOTS v1 (Boss of the SOC) is published by Splunk under CC0: https://github.com/splunk/botsv1
"""
import argparse
import gzip
import hashlib
import json
import re
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from common import ROOT, add_sent, format_time

BASE_URL = "https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.{}.json.gz"
SOURCES = ("iis", "fgt_utm", "stream-http", "suricata")
RAW, READY = ROOT / "data" / "raw", ROOT / "data" / "ready"
FILE_BYTES = 10 * 1024 * 1024
MAX_TEXT = 2000
ZONES = {"UTC": "+00:00", "GMT": "+00:00", "Z": "+00:00", "MDT": "-06:00", "MST": "-07:00"}  # MDT: US Mountain time
IIS_COLUMNS = ("date time s_ip cs_method cs_uri_stem cs_uri_query s_port cs_username c_ip "
               "cs_user_agent cs_referer sc_status").split()
# Original names are kept on purpose. NiFi turns them into common names.
KEEP = ("src_ip", "dest_ip", "c_ip", "s_ip", "srcip", "dstip", "http_method", "cs_method", "action",
        "status", "sc_status", "uri_path", "cs_uri_stem", "url", "http_user_agent", "cs_user_agent", "agent",
        "form_data", "signature", "msg", "user", "cs_username")


@dataclass
class Summary:
    kept: int = 0
    skipped_time: int = 0
    skipped_bad: int = 0
    skipped_other: int = 0
    duplicates: int = 0
    bytes_written: int = 0
    limit_reached: bool = False


def parse_time(value) -> datetime | None:
    text = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        return datetime.fromtimestamp(float(text), timezone.utc)
    text = re.sub(r"\s*(UTC|GMT|Z|MDT|MST)$", lambda zone: ZONES[zone[1]], text)
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def read_json(line: str) -> dict:
    """Some BOTS lines contain escapes that JSON does not allow, such as \\$. They are repaired, not dropped."""
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return json.loads(re.sub(r"\\(.)", lambda m: m[0] if m[1] in '"\\/bfnrtu' else "\\\\" + m[1], line))


def flatten(record: dict) -> dict:
    """Join the exported fields with the fields inside the original log line (_raw)."""
    outer = record["result"] if isinstance(record.get("result"), dict) else record
    raw = outer.get("_raw")
    inner = {}
    if isinstance(raw, dict):
        inner = raw
    elif isinstance(raw, str) and raw.lstrip().startswith("{"):
        try:
            inner = read_json(raw)
        except json.JSONDecodeError:
            inner = {}  # the exported fields are still good
    elif isinstance(raw, str) and re.search(r"\bsrcip=", raw):
        inner = {k: quoted or plain for k, quoted, plain in re.findall(r'(\w+)=(?:"([^"]*)"|(\S*))', raw)}
    elif isinstance(raw, str) and re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ", raw):
        inner = dict(zip(IIS_COLUMNS, raw.split()))
    if isinstance(inner.get("alert"), dict):
        inner = {**inner, "signature": inner["alert"].get("signature"), "action": inner["alert"].get("action")}
    if isinstance(inner.get("http"), dict):
        web = inner["http"]
        inner = {**inner, "url": web.get("url"), "http_method": web.get("http_method"),
                 "status": web.get("status"), "http_user_agent": web.get("http_user_agent")}
    return {**inner, **{k: v for k, v in outer.items() if v not in (None, "") and k != "_raw"}}


def clean(value):
    if isinstance(value, list):
        value = value[0] if value else None
    return None if value in (None, "", "-") else str(value)[:MAX_TEXT]


def find_time(event: dict) -> datetime | None:
    for name in ("_time", "timestamp"):
        if event.get(name):
            return parse_time(event[name])
    if event.get("date") and event.get("time"):  # firewall and IIS lines keep them apart
        return parse_time(f"{event['date']} {event['time']}")
    return parse_time(event["time"]) if event.get("time") else None


def prepare(src: Path, out_dir: Path, start: datetime, end: datetime, max_bytes: int) -> Summary:
    out_dir.mkdir(parents=True, exist_ok=True)
    sourcetype = src.name.removeprefix("botsv1.").removesuffix(".json.gz")
    summary, seen, batch, batch_bytes, number = Summary(), set(), [], 0, 0

    def save():
        nonlocal batch, batch_bytes, number
        if not batch:
            return
        number += 1
        final = out_dir / f"{sourcetype}-{number:04d}.json"
        partial = final.with_suffix(".part")
        partial.write_bytes(b"".join(batch))
        partial.replace(final)  # NiFi only looks for .json, so it never reads half a file.
        batch, batch_bytes = [], 0

    with gzip.open(src, "rt", encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if not line.strip():
                continue
            if sourcetype == "suricata" and not re.search(r'event_type\\?": ?\\?"alert', line):
                summary.skipped_other += 1  # DNS, traffic and other events that are not warnings. A quick look is enough.
                continue
            try:
                event = flatten(read_json(line))
                moment = find_time(event)
            except (ValueError, AttributeError, TypeError):
                moment = None
            if moment is None:
                summary.skipped_bad += 1
                continue
            if not start <= moment < end:
                summary.skipped_time += 1
                continue
            if sourcetype.startswith("fgt"):
                event.pop("http_method", None)  # Fortinet writes the connection type here ("direct")
            event_id = hashlib.sha256(line.strip().encode()).hexdigest()
            if event_id in seen:
                summary.duplicates += 1
                continue
            row = {"event_id": event_id, "time": format_time(moment), "sourcetype": sourcetype}
            row.update({k: v for k in KEEP if (v := clean(event.get(k))) is not None})
            data = (json.dumps(row) + "\n").encode()
            if summary.bytes_written + len(data) > max_bytes:
                summary.limit_reached = True
                break
            if batch_bytes + len(data) > FILE_BYTES:
                save()
            seen.add(event_id)
            batch.append(data)
            batch_bytes += len(data)
            summary.bytes_written += len(data)
            summary.kept += 1
    save()
    return summary


def check_size(total_bytes: int, limit_gb: float = 4):
    if total_bytes > limit_gb * 2**30:
        raise SystemExit(f"The downloads are too large: {total_bytes / 2**30:.1f} GB. Nothing was downloaded.")


def to_prepare(raw: Path, ready: Path) -> list[str]:
    """Files that are completely downloaded and were not prepared before."""
    return [name for name in SOURCES
            if (raw / f"botsv1.{name}.json.gz").exists() and not any(ready.glob(f"{name}-*.json"))]


def size_of(url: str) -> int:
    with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=30) as reply:
        return int(reply.headers["Content-Length"])


def fetch(url: str, target: Path, size: int, tries: int = 60):
    """Download a file. After a dropped connection it continues where it stopped, even after a restart."""
    partial = target.with_name(target.name + ".part")
    shown = -1
    for _ in range(tries):
        done = partial.stat().st_size if partial.exists() else 0
        if done >= size:
            break
        try:
            request = urllib.request.Request(url, headers={"Range": f"bytes={done}-"})
            with urllib.request.urlopen(request, timeout=60) as reply:
                if reply.status != 206:  # the server sent the whole file again
                    done = 0
                with partial.open("ab" if done else "wb") as file:
                    while block := reply.read(256 * 1024):
                        file.write(block)
                        done += len(block)
                        percent = done * 100 // size
                        if percent // 10 != shown:
                            shown = percent // 10
                            print(f"  {target.name}: {percent}%", flush=True)
        except OSError as error:
            print(f"  Connection problem ({error}). Continuing in 10 seconds...", flush=True)
            time.sleep(10)
    if not partial.exists() or partial.stat().st_size != size:
        raise SystemExit(f"{target.name} did not finish. Run this again to continue.")
    partial.replace(target)


def download(name: str) -> Path:
    target = RAW / f"botsv1.{name}.json.gz"
    if not target.exists():
        url = BASE_URL.format(name)
        fetch(url, target, size_of(url))
    return target


def layout(path: Path) -> str:
    """The first record of a file, and what this script understood from it."""
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as lines:
        line = next(lines)
    event = flatten(read_json(line))
    used = {k: clean(event[k]) for k in KEEP if event.get(k)}
    return f"== {path.name}\n{line[:1500].strip()}\nTime: {find_time(event)}\nFields: {used}\n"


def note(text: str):
    """Show the text, and also save it so that it can be read later."""
    print(text, flush=True)
    with (ROOT / "data" / "last_prepare.txt").open("a", encoding="utf-8") as file:
        file.write(text + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", action="store_true", help="only show how big the downloads are")
    parser.add_argument("--inspect", action="store_true", help="download the files and show the first record of each")
    parser.add_argument("--day", default="2016-08-10", help="day to keep, in UTC")
    parser.add_argument("--max-mb", type=int, default=400, help="limit for all files together")
    args = parser.parse_args()
    if args.max_mb > 450:
        parser.error("Splunk Free allows 500 MB a day. Please stay at 450 or less.")

    if args.sizes:
        sizes = {name: size_of(BASE_URL.format(name)) / 2**20 for name in SOURCES}
        for name, size in sizes.items():
            note(f"{name:12} {size:8.0f} MB")
        note(f"{'total':12} {sum(sizes.values()):8.0f} MB")
        return
    RAW.mkdir(parents=True, exist_ok=True)
    if args.inspect:
        check_size(sum(size_of(BASE_URL.format(n)) for n in SOURCES if not (RAW / f"botsv1.{n}.json.gz").exists()))
        for name in SOURCES:
            note(layout(download(name)))
        return
    start = datetime.fromisoformat(args.day).replace(tzinfo=timezone.utc)
    names = to_prepare(RAW, READY)
    for name in names:
        summary = prepare(RAW / f"botsv1.{name}.json.gz", READY, start, start + timedelta(days=1),
                          args.max_mb * 10**6 // len(SOURCES))
        add_sent(file=summary.kept)
        note(f"{name}: {summary}")
    for name in SOURCES:
        if not (RAW / f"botsv1.{name}.json.gz").exists():
            note(f"{name}: not downloaded yet. Run check_attack_logs.cmd, then load_attack_logs.cmd again.")
    if not names:
        note("Nothing new to load.")


if __name__ == "__main__":
    main()
