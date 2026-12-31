# The project in pictures

Taken on 31 December 2026, while `test_attack.cmd` was running. The numbers on the arrows match the boxes in each picture. Splunk and NiFi show UTC, which is two hours behind Cairo.

**The flow:** files, Kafka and PostgreSQL → NiFi → Splunk.

## The full pipeline

All 20 boxes, drawn from the flow file that NiFi exported:

![The full pipeline: three sources, one cleaning path and the rejected path](screenshots/12-full-pipeline-drawing.png)

## The five tools in Docker

![Docker Desktop with five running containers](screenshots/00-docker.png)

## Step 1: Kafka receives the live web logs

![Kafka topics logs.live and logs.rejected](screenshots/01-kafka-topics.png)

One web log, before NiFi changes it:

![One Kafka message with client_ip and path](screenshots/02-kafka-message.png)

NiFi reads from Kafka and is not behind:

![Kafka consumer nifi with a lag of 0](screenshots/03-kafka-consumers.png)

## Step 2: NiFi joins the three sources

![NiFi first page with 20 running boxes](screenshots/04-nifi-home.png)

Inside the box (two screenshots joined, because the flow is taller than the screen):

![The full NiFi flow with three sources](screenshots/05-nifi-full-flow.png)

The lower half, box by box:

![The cleaning steps and the rejected path in NiFi](screenshots/06-nifi-clean-steps.png)

## Step 3: A bad record is kept with its reason

![The rejected record in Kafka with its reason](screenshots/07-rejected-record.png)

## Step 4: Splunk receives one common format

![Records from three sources with the same fields](screenshots/08-splunk-one-format.png)

## Step 5: Splunk finds the live attack

![Live dashboard with 189 failed logins from one address](screenshots/09-splunk-live.png)

![List of alerts raised by Splunk](screenshots/10-splunk-alerts.png)

## Step 6: Splunk tells the story of the real attack

![Timeline of the 2016 attack](screenshots/11-splunk-real-attack.png)

The full story is in the [investigation](investigation.md).
