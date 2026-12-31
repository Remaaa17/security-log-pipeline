"""Follows one batch of records through NiFi, from its source to Splunk, and shows it before and after."""
import json
import sys
import time

from common import ROOT, settings

sys.path.insert(0, str(ROOT / "nifi"))


def ask(nifi, path: str, body: dict) -> dict:
    """NiFi answers these questions in the background: ask, wait until it has finished, then clean up."""
    name = "lineage" if "lineage" in path else "provenance"
    answer = nifi.call("POST", path, json={name: {"request": body}})[name]
    place = f"{path}/{answer['id']}"
    for _ in range(60):
        if answer["finished"]:
            break
        time.sleep(0.5)
        answer = nifi.call("GET", place)[name]
    nifi.call("DELETE", place)
    return answer["results"]


def steps(nifi, send_id: str, origin: str) -> list[dict]:
    """Every step of the newest batch from one source that reached Splunk, oldest first."""
    sent = ask(nifi, "/provenance", {
        "maxResults": 200, "summarize": True, "incrementalResults": False,
        "searchTerms": {"ProcessorID": {"value": send_id, "inverse": False},
                        "EventType": {"value": "SEND", "inverse": False}}})
    chosen = None
    for item in sorted(sent["provenanceEvents"], key=lambda e: -int(e["eventId"])):
        event = nifi.call("GET", f"/provenance-events/{item['eventId']}")["provenanceEvent"]
        labels = {a["name"]: a["value"] for a in event.get("attributes", [])}
        if labels.get("origin") == origin:
            chosen = event
            break
    if not chosen:
        return []
    # Some boxes put the records into a new batch, so the parent batches are followed as well.
    waiting, visited, found = [chosen["flowFileUuid"]], set(), {}
    while waiting:
        batch = waiting.pop()
        if batch in visited:
            continue
        visited.add(batch)
        lineage = ask(nifi, "/provenance/lineage", {"lineageRequestType": "FLOWFILE", "uuid": batch})
        for node in lineage["nodes"]:
            if node["type"] != "EVENT" or node["id"] in found:
                continue
            event = nifi.call("GET", f"/provenance-events/{node['id']}")["provenanceEvent"]
            found[node["id"]] = (node["millis"], int(node["id"]), event)
            waiting += event.get("parentUuids") or []
    # A sibling batch (for example the removed duplicates) and everything after Splunk are not part of this journey.
    ordered = [event for _, _, event in sorted(found.values(), key=lambda item: item[:2])]
    return [e for e in ordered if e["flowFileUuid"] in visited and int(e["eventId"]) <= int(chosen["eventId"])
            and e["eventType"] != "DROP"]


def pretty(content: str) -> str:
    """The first record of a batch, one field on each line."""
    for text in (content, content.strip().splitlines()[0] if content.strip() else ""):
        try:
            record = json.loads(text)
        except ValueError:
            continue
        return json.dumps(record[0] if isinstance(record, list) and record else record, indent=2)
    return content[:500]


def content_of(nifi, event: dict) -> str:
    reply = nifi.http.get(f"{nifi.base}/provenance-events/{event['eventId']}/content/output", timeout=60)
    return pretty(reply.text) if reply.ok else "(NiFi no longer keeps this content)"


def trace(nifi, group: str, origin: str) -> str:
    boxes = nifi.call("GET", f"/process-groups/{group}/processors")["processors"]
    send_id = next(b["id"] for b in boxes if b["component"]["name"] == "Send to Splunk")
    found = steps(nifi, send_id, origin)
    if not found:
        return f"No recent batch from {origin}. Create live data first, then try again."
    lines = [f"The journey of one batch from {origin}:", ""]
    lines += [f"{n:>2}. {e['eventTime']:28} {e['eventType']:20} {e['componentName']}" for n, e in enumerate(found, 1)]
    lines += ["", "First record BEFORE NiFi changed it:", content_of(nifi, found[0]),
              "", "The same batch AFTER, as Splunk received it:", content_of(nifi, found[-1])]
    return "\n".join(lines)


def main():
    from deploy_flow import NiFi, find_running
    env = settings()
    nifi = NiFi(env["NIFI_PORT"], env["NIFI_USER"], env["NIFI_PASSWORD"])
    group = find_running(nifi)
    if not group:
        raise SystemExit("The flow is not running. Run start.cmd first.")
    try:
        text = trace(nifi, group, sys.argv[1] if len(sys.argv) > 1 else "kafka")
    except SystemExit as error:
        text = f"NiFi could not answer: {error}"
    print(text)
    (ROOT / "data" / "last_trace.txt").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
