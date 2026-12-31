# Test results, 31 December 2026

Run on one Windows PC with `final_tests.cmd` and `follow_one_record.cmd`. The live data is simulated.

| Test | Result |
|---|---|
| Six minutes of normal traffic raises no alert | Passed: 0 new alerts |
| A website scan raises **Website scanning** | Passed: 1 new alert |
| Password guessing raises **Password guessing** | Passed on 30 December |
| NiFi is stopped for two minutes while data keeps arriving | Passed: nothing lost |
| One batch can be followed from Kafka to Splunk | Passed: 11 steps |

## Every record is accounted for

| Source | Sent | In Splunk | Rejected | Missing |
|---|---|---|---|---|
| Files | 68,167 | 68,166 | 1 (no source address) | 0 |
| Kafka | 6,263 | 6,263 | 0 | 0 |
| Database | 1,250 | 1,250 | 0 | 0 |

## Stopping NiFi

NiFi was stopped at 02:22:54 and started again at 02:24:55, while the live script kept sending. Kafka and PostgreSQL kept the data. When NiFi was back, it continued where it had stopped.

## The journey of one batch

| Step | Box | What happened |
|---|---|---|
| 1 | Read live web logs | Received from Kafka |
| 2 | Tag web logs | Source noted |
| 3 | Rename fields of web logs | `client_ip` became `src_ip`, and so on |
| 4 | Add labels | |
| 5 | Hide passwords | |
| 6-7 | Check records | Record is valid |
| 8 | Remove duplicates | Record is new |
| 9-10 | Add computer details | `192.168.250.70` became "Main web server", high importance |
| 11 | Send to Splunk | Delivered |

Before:

```json
{"time": "2026-12-31T00:22:51.174Z", "client_ip": "10.7.93.164", "server_ip": "192.168.250.70",
 "method": "POST", "path": "/login", "status": 200, "username": "ali"}
```

After:

```json
{"event_time": "2026-12-31T00:22:51.174Z", "src_ip": "10.7.93.164", "dest_ip": "192.168.250.70",
 "asset_name": "Main web server", "asset_importance": "high", "action": "POST", "url": "/login",
 "status": "200", "user": "ali", "origin": "kafka", "category": "web", "source_type": "web", "dataset": "live"}
```

## Not tested

- Setting up the finished version on a different, empty computer.
- The light setup for computers with 8 GB of memory.
