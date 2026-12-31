"""Compares what was sent with what arrived: sent = in Splunk + rejected."""
import json

from common import ROOT, read_sent, settings

SOURCES = ("file", "kafka", "database")


def compare(sent: dict, arrived: dict, rejected: dict) -> list[str]:
    lines = [f"{'source':10}{'sent':>10}{'Splunk':>10}{'rejected':>10}  result"]
    for source in SOURCES:
        missing = sent.get(source, 0) - arrived.get(source, 0) - rejected.get(source, 0)
        result = "OK" if missing == 0 else f"{missing} missing" if missing > 0 else f"{-missing} extra"
        lines.append(f"{source:10}{sent.get(source, 0):>10}{arrived.get(source, 0):>10}"
                     f"{rejected.get(source, 0):>10}  {result}")
    return lines


def alert_lines(reply: dict) -> list[str]:
    rows = [f"  {e['name']}: {e['content']['triggered_alert_count']}" for e in reply["entry"] if e["name"] != "-"]
    return rows or ["  none yet"]


def fired_alerts(env: dict) -> dict:
    import requests
    reply = requests.get(f"https://127.0.0.1:{env['SPLUNK_API_PORT']}/servicesNS/-/-/alerts/fired_alerts",
                         auth=("admin", env["SPLUNK_PASSWORD"]), verify=False, timeout=60,
                         params={"output_mode": "json", "count": 0})
    reply.raise_for_status()
    return reply.json()


def count_splunk(env: dict) -> dict:
    import requests
    import urllib3
    urllib3.disable_warnings()  # Splunk makes its own certificate; this only talks to this computer.
    reply = requests.post(
        f"https://127.0.0.1:{env['SPLUNK_API_PORT']}/services/search/jobs/export",
        auth=("admin", env["SPLUNK_PASSWORD"]), verify=False, timeout=120,
        data={"search": "search index=security_logs category!=rejected earliest=0 latest=now "
                        "| stats count by origin", "output_mode": "json", "preview": "false"})
    reply.raise_for_status()
    rows = [json.loads(line).get("result") for line in reply.text.splitlines() if line.strip()]
    return {row["origin"]: int(row["count"]) for row in rows if row}


def count_rejected(env: dict) -> dict:
    from kafka import KafkaConsumer
    consumer = KafkaConsumer("logs.rejected", bootstrap_servers=f"127.0.0.1:{env['KAFKA_PORT']}",
                             auto_offset_reset="earliest", enable_auto_commit=False, consumer_timeout_ms=8000)
    totals = {}
    for message in consumer:
        origin = dict(message.headers).get("origin", b"kafka").decode()
        totals[origin] = totals.get(origin, 0) + 1
    consumer.close()
    return totals


def main():
    env = settings()
    table = "\n".join(compare(read_sent(), count_splunk(env), count_rejected(env)))
    table += "\n\nAlerts raised by Splunk in the last 24 hours:\n" + "\n".join(alert_lines(fired_alerts(env)))
    print(table)
    (ROOT / "data" / "last_check.txt").write_text(table + "\n", encoding="utf-8")
    print("Records you add by hand show as 'extra'. If some are missing, wait one minute and try again.")


if __name__ == "__main__":
    main()
