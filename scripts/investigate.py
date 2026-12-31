"""Runs the searches behind docs/investigation.md in Splunk and saves the results."""
from common import ROOT, settings

BASE = "index=security_logs dataset=bots"
ADMIN = f'{BASE} category=web source_type="stream-http" action=POST url="*administrator/index.php*"'
SEARCHES = {
    "1. Events by log type": f"{BASE} | stats count by source_type, category",
    "2. Warnings by attacker": f"{BASE} category=ids_alert | stats count dc(message) as kinds by src_ip | sort - count | head 10",
    "3. Most common warnings": f"{BASE} category=ids_alert | stats count by message, src_ip | sort - count | head 15",
    "4. Web requests by address": f'{BASE} source_type="stream-http" dest_ip="192.168.250.70" '
                                  "| stats count min(_time) as first max(_time) as last by src_ip | sort - count | head 8 "
                                  "| convert timeformat=\"%Y-%m-%d %H:%M:%S\" ctime(first) ctime(last)",
    "5. Login attempts on the admin page": f"{ADMIN} | stats count as attempts min(_time) as first max(_time) as last "
                                           "by src_ip, user_agent | sort - attempts "
                                           "| convert timeformat=\"%Y-%m-%d %H:%M:%S\" ctime(first) ctime(last)",
    "6. What the second address did on the admin page": f'{ADMIN} src_ip="40.80.148.42" | sort _time '
                                                        "| eval time=strftime(_time, \"%H:%M:%S\") "
                                                        "| eval message=substr(message, 1, 140) | table time status url message",
    "7. Uploaded programs": f'{BASE} category=web action=POST (message="*.exe*" OR message="*.php*" OR url="*upload*") '
                            '| stats count by src_ip, url | sort - count | head 10',
    "8. The picture on the hacked page": f'{BASE} "imnotbatman" | stats count min(_time) as first by src_ip, dest_ip, url '
                                         "| convert timeformat=\"%Y-%m-%d %H:%M:%S\" ctime(first)",
    "9. Web server calling other computers": f'{BASE} src_ip="192.168.250.70" category=web '
                                             "| stats count by dest_ip, url | sort - count | head 10",
    "11. First and last request of the guessing program, and the next admin login": (
        f'{BASE} source_type="stream-http" action=POST url="*administrator/index.php*" message="*passwd=*" '
        '| stats count min(_time) as first max(_time) as last by src_ip, user_agent, status '
        '| convert timeformat="%Y-%m-%d %H:%M:%S" ctime(first) ctime(last)'),
    "10. Passwords that were not hidden (must be empty)":
        'index=security_logs "passwd=" | regex _raw="passwd=[^*&\\\\\\\\\\"]" | stats count',
}


def table(rows: list[dict]) -> str:
    if not rows:
        return "(no results)"
    names = list(dict.fromkeys(name for row in rows for name in row))
    cells = [names] + [[str(row.get(name, "")) for name in names] for row in rows]
    widths = [max(len(line[i]) for line in cells) for i in range(len(names))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip() for line in cells)


def search(env: dict, text: str) -> list[dict]:
    import requests
    import urllib3
    urllib3.disable_warnings()  # Splunk makes its own certificate; this only talks to this computer.
    reply = requests.post(
        f"https://127.0.0.1:{env['SPLUNK_API_PORT']}/services/search/jobs", verify=False, timeout=180,
        auth=("admin", env["SPLUNK_PASSWORD"]),
        data={"search": "search " + text, "exec_mode": "oneshot", "output_mode": "json", "count": 50,
              "earliest_time": "0", "latest_time": "now"})
    reply.raise_for_status()
    return reply.json().get("results", [])


def reload_dashboards(env: dict):
    """Splunk keeps dashboards in memory. This makes it read changed files again without a restart."""
    import requests
    requests.get(f"https://127.0.0.1:{env['SPLUNK_API_PORT']}/servicesNS/nobody/seclog_app/data/ui/views/_reload",
                 auth=("admin", env["SPLUNK_PASSWORD"]), verify=False, timeout=60).raise_for_status()


def main():
    env = settings()
    parts = [f"== {title}\n{table(search(env, text))}\n" for title, text in SEARCHES.items()]
    text = "All times are UTC.\n\n" + "\n".join(parts)
    print(text)
    reload_dashboards(env)
    (ROOT / "data" / "last_investigation.txt").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
