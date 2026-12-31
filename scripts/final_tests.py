"""The last tests: website scanning, quiet normal traffic, and stopping NiFi while data keeps arriving."""
import subprocess
import sys
import time
from datetime import datetime

from check_counts import SOURCES, compare, count_rejected, count_splunk, fired_alerts
from common import ROOT, read_sent, settings
from start import compose, wait_until_healthy

LOG = ROOT / "data" / "last_tests.txt"
sys.path.insert(0, str(ROOT / "nifi"))


def note(text: str):
    print(text, flush=True)
    with LOG.open("a", encoding="utf-8") as file:
        file.write(text + "\n")


def new_alerts(before: dict, after: dict) -> dict:
    def counts(reply):
        return {e["name"]: int(e["content"]["triggered_alert_count"]) for e in reply["entry"] if e["name"] != "-"}
    old, new = counts(before), counts(after)
    return {name: count - old.get(name, 0) for name, count in new.items()}


def missing(sent: dict, arrived: dict, rejected: dict) -> dict:
    gaps = {s: sent.get(s, 0) - arrived.get(s, 0) - rejected.get(s, 0) for s in SOURCES}
    return {source: gap for source, gap in gaps.items() if gap}


def live(mode: str, minutes: float) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, str(ROOT / "scripts" / "live_data.py"), "--mode", mode,
                             "--minutes", str(minutes)], cwd=ROOT)


def counts_match(env: dict, minutes: int = 6) -> bool:
    for _ in range(minutes * 4):
        arrived, rejected = count_splunk(env), count_rejected(env)
        if not missing(read_sent(), arrived, rejected):
            break
        time.sleep(15)
    note("\n".join(compare(read_sent(), arrived, rejected)))
    return not missing(read_sent(), arrived, rejected)


def main():
    from deploy_flow import NiFi, find_running, report
    from trace_record import trace
    LOG.write_text(f"Started {datetime.now():%Y-%m-%d %H:%M}\n", encoding="utf-8")
    env = settings()
    results = {}

    def login():
        nifi = NiFi(env["NIFI_PORT"], env["NIFI_USER"], env["NIFI_PASSWORD"])
        group = find_running(nifi)
        if not group:
            raise SystemExit("The flow is not running. Run start.cmd first.")
        return nifi, group

    login()
    note("\n== TEST 1: normal traffic must not raise an alert (6 minutes)")
    before = fired_alerts(env)
    live("normal", 6).wait()
    time.sleep(75)
    fired = new_alerts(before, fired_alerts(env))
    note(f"New alerts: {fired}")
    results["Normal traffic stays quiet"] = not any(fired.values())

    note("\n== TEST 2: website scanning must raise its alert (4 minutes)")
    before = fired_alerts(env)
    attack = live("scan", 4)
    time.sleep(120)
    nifi, group = login()
    note("\n".join(report(nifi, group)))
    attack.wait()
    time.sleep(75)
    fired = new_alerts(before, fired_alerts(env))
    note(f"New alerts: {fired}")
    results["Website scanning is detected"] = fired.get("Website scanning", 0) > 0
    results["All records arrived"] = counts_match(env)

    note("\n== TEST 3: NiFi is stopped for two minutes while data keeps arriving")
    traffic = live("normal", 4)
    time.sleep(20)
    compose("stop", "nifi")
    note(f"NiFi stopped at {datetime.now():%H:%M:%S}")
    try:
        time.sleep(120)
    finally:
        compose("start", "nifi")
        note(f"NiFi started again at {datetime.now():%H:%M:%S}")
    traffic.wait()
    wait_until_healthy()
    results["Nothing lost after the stop"] = counts_match(env)

    note("\n== TEST 4: follow one batch of web logs through NiFi")
    nifi, group = login()
    text = trace(nifi, group, "kafka")
    note(text)
    results["One batch can be followed"] = "Send to Splunk" in text

    note("\n== RESULT")
    for name, passed in results.items():
        note(f"{'PASSED' if passed else 'FAILED'}  {name}")
    note("Finished")


if __name__ == "__main__":
    main()
