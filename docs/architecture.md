# How it works

```mermaid
flowchart LR
    F[BOTS v1 files] --> A1[Find and open files]
    W[Live web logs] --> K[(Kafka)] --> A2[Read messages]
    P[(PostgreSQL logins)] --> A3[Read new rows]
    subgraph NiFi
        A1 --> R1[Rename fields]
        A2 --> R2[Rename fields]
        A3 --> R3[Rename fields]
        R1 & R2 & R3 --> L[Add labels] --> H[Hide passwords] --> C[Check] --> D[Remove duplicates] --> E[Add computer details]
        C -- bad record --> X[Rejected, with the reason]
    end
    E --> S[(Splunk)] --> B[Dashboards and alerts]
```

## Each NiFi box

| Box | What it does | Why |
|---|---|---|
| Find / Open attack files | Picks up new files in `data/ready` | Source 1 |
| Read live web logs | Reads messages from the Kafka topic `logs.live` | Source 2 |
| Read staff logins | Asks the database only for rows with a new `id` | Source 3 |
| Tag ... | Notes which source the data came from | You can compare sources in Splunk |
| Rename fields ... | Changes `client_ip`, `c_ip`, `srcip` and others to `src_ip` | One search works for every log |
| Add labels | Writes the tags into each record | |
| Hide passwords | Changes `passwd=abc` to `passwd=***` | Passwords must not reach Splunk |
| Check records | Needs an id, a valid time and a source address | Bad records are kept, not lost |
| Remove duplicates | Remembers the last 500,000 event ids | Safe to load a file twice |
| Add computer details | Looks up the target address in the `assets` table | "Main web server" is clearer than a number |
| Send to Splunk | Sends over HTTP and tries again if Splunk is down | No data is lost |

## Common fields

`event_id`, `event_time`, `origin`, `source_type`, `category`, `src_ip`, `dest_ip`, `asset_name`, `asset_importance`, `user`, `action`, `status`, `url`, `user_agent`, `message`, `dataset`

## Problems found on the first real run

| Problem | Cause | Fix |
|---|---|---|
| The flow never started | One reader setting was `infer`, but NiFi needs `infer-schema`. NiFi waits silently for a service with a wrong setting. | Correct value, and the script now names the faulty service |
| No Kafka messages arrived | NiFi connects to Kafka with SSL by default. This Kafka uses a plain connection inside Docker. | `security.protocol = PLAINTEXT` |
| The exported flow contained the Splunk key | NiFi does not treat that field as a secret | Secrets are replaced before the file is saved |
| All real records would have been skipped | The files use US Mountain time (`MDT`) | The time zone is converted to UTC |
| 418 web records could not be read | They contain escapes that JSON does not allow | The records are repaired |

## Two Splunk settings that matter

- `MAX_DAYS_AGO = 5000`: Splunk normally does not trust dates older than 2000 days. The attack is from 2016.
- `frozenTimePeriodInSecs = 630720000`: Splunk normally removes data after about six years.

## Limits

- One server for each tool, so this is a demonstration and not a production system.
- Traffic between the tools is not encrypted. It stays inside Docker on one computer.
- Passwords are hidden before Splunk, but the original attack logs in `data/`, and NiFi's own record history, still contain the 2016 passwords.
- The computer names and importance levels are examples.
