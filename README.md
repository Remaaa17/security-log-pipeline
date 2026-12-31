# NiFi + Splunk Security Log Pipeline

NiFi collects logs from three different sources, turns them into one format and sends them to Splunk. Splunk shows the attacks and raises alerts.

[![Preview of the project video](docs/video/preview.gif)](docs/video/security-log-pipeline-video.mp4)

[Watch the 94-second video](docs/video/security-log-pipeline-video.mp4) · [See the whole project in pictures](docs/walkthrough.md)

```
1. FILES     real attack logs (BOTS v1) ---+
2. STREAM    live web logs --> Kafka ------+--> NiFi --> Splunk --> dashboards + alerts
3. DATABASE  staff logins (PostgreSQL) ----+      |
                                                  +--> rejected records, with the reason
```

The attack logs are a public dataset from Splunk. The live logs and staff logins are simulated.

## Results

| Test | Result |
|---|---|
| 68,167 real security records loaded | 68,166 in Splunk, 1 rejected with its reason |
| NiFi stopped for two minutes while data kept arriving | Nothing lost |
| Simulated password guessing and website scanning | Splunk raised both alerts |
| Six minutes of normal traffic | No false alert |

**The live attack in Splunk.** One address, seen in two different sources:

![Splunk dashboard with 189 failed logins from one address](docs/screenshots/09-splunk-live.png)

**The real attack from 2016.** A scan, password guessing, then the admin login:

![Timeline of the 2016 attack](docs/screenshots/11-splunk-real-attack.png)

**The NiFi flow, box by box:**

<img src="docs/screenshots/12-full-pipeline-drawing.png" alt="The full pipeline in 20 boxes" width="760">

More: [test results](docs/test-results.md) · [the investigation](docs/investigation.md)

## What you need

- Windows 10 or 11 with [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running
- Python 3.10 or newer
- About 30 GB of free disk space (estimate)
- 16 GB of memory, or 8 GB with other programs closed

## Set up (once)

First download this project: **Code > Download ZIP**, then unzip it.

1. Open Docker Desktop and wait until it is ready.
2. Double-click **`start.cmd`**. It creates passwords, asks about the Splunk licence, downloads the tools, starts them and builds the NiFi flow.
3. When it says **READY**, double-click **`test_attack.cmd`** to simulate an attack.

You can run `start.cmd` again at any time. If your computer has less than 15 GB of memory, it uses smaller limits by itself.

4. Double-click **`check_attack_logs.cmd`**. It shows the download sizes, downloads the four real log files (about 625 MB) and shows one record of each. If your internet drops, run it again and it continues.
5. Double-click **`load_attack_logs.cmd`**. NiFi loads the events of the attack day, and the results of the investigation searches are saved in `data/last_investigation.txt`.

## Open the tools

| Tool | Address | User | Password |
|---|---|---|---|
| NiFi | https://localhost:8443/nifi | `admin` | `NIFI_PASSWORD` in `.env` |
| Kafka UI (view only) | http://localhost:8091 | none | none |
| Splunk | http://localhost:8000 | `admin` | `SPLUNK_PASSWORD` in `.env` |

Your browser warns about the NiFi certificate because NiFi made it itself. For this address on your own computer, you can continue. In Splunk, open the app **Security Log Pipeline**.

## Create live data

```powershell
.venv\Scripts\python scripts/live_data.py --mode normal --minutes 10
.venv\Scripts\python scripts/live_data.py --mode bruteforce --minutes 5
.venv\Scripts\python scripts/live_data.py --mode scan --minutes 5
```

`bruteforce` should raise the alert **Password guessing** and `scan` should raise **Website scanning**, in about two minutes. See **Activity > Triggered Alerts** in Splunk.

## Check that nothing is lost

```powershell
.venv\Scripts\python scripts/check_counts.py
```

## More tools

| Double-click | What it does |
|---|---|
| `follow_one_record.cmd` | Shows the journey of one batch through NiFi, before and after |
| `show_sources.cmd` | Shows the attack files and the newest rows in the database |
| `investigate.cmd` | Runs the searches behind the investigation report |
| `final_tests.cmd` | Tests the alerts, and stops NiFi for two minutes to prove that nothing is lost (about 20 minutes) |

## Stop, start and delete

| You want to | Command |
|---|---|
| Stop, keep the data | `docker compose stop` |
| Start again | `docker compose start` |
| Delete everything, including all data in Splunk | `docker compose down -v` |

After `down -v`, also delete `data/sent.json` and the files in `data/ready`.

## Common problems

| Problem | Solution |
|---|---|
| `port is already allocated` | Another program uses that port, for example a Splunk you installed before. Change the port in `.env`, for example `SPLUNK_WEB_PORT=8001`, and start again. |
| Splunk says `Login failed` | Use `admin` and only the text after `SPLUNK_PASSWORD=` in `.env`. The NiFi password is different. |
| `Read the Splunk licence note in .env` | Run `start.cmd` and answer the licence question. |
| A tool stops by itself | Usually too little memory. Close other programs or restart Docker Desktop. |
| The tools are slow or stop | Stop your other Docker projects first. All tools together need about 6 GB. |
| `NiFi login failed` | NiFi may still be starting. Wait two minutes and try again. |
| Splunk stops searching | More than 500 MB a day was loaded too often. Wait, and use a smaller `--max-mb`. |
| Alerts stopped after 60 days | Splunk Free has no alerts. The panel **Suspicious addresses** uses the same rules and still works. |

## Where to look when something fails

The scripts save their last results in `data/`: `last_flow_build.txt` (NiFi), `last_kafka.txt` (Kafka), `last_check.txt` (counts and alerts), `last_prepare.txt` and `last_investigation.txt`.

## Tests

```powershell
.venv\Scripts\python -m pytest
```

These test the scripts and settings files. They do not need Docker.

More: [how it works](docs/architecture.md) · [investigation](docs/investigation.md) · [test results](docs/test-results.md) · [the project in pictures](docs/walkthrough.md) · [94-second video](docs/video/security-log-pipeline-video.mp4)

Attack data: [Boss of the SOC v1](https://github.com/splunk/botsv1) by Ryan Kovar, David Herrald and James Brodsky, CC0.
