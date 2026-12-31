"""Builds the whole NiFi flow through NiFi's own API.

Run it again at any time: it replaces the old flow. Event ids stop records from being loaded twice.
"""
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GROUP = "Security Log Pipeline"

COMMON_FIELDS = ["event_id", "event_time", "origin", "source_type", "category", "src_ip", "dest_ip",
                 "asset_name", "asset_importance", "user", "action", "status", "url", "user_agent",
                 "message", "dataset"]

TIME_REGEX = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z"
IP_REGEX = "[0-9a-fA-F.:]{3,45}"
GOOD_TIME = f"/time[matchesRegex(., '{TIME_REGEX}')]"

# Stops at the end of the value: & " \ or a space.
PASSWORD_PATTERN = r'(?i)((?:passwd|password|pwd)=)[^&"\\\s]+'
PASSWORD_REPLACEMENT = "$1***"

# common name <- where to find it in each source
MAPPINGS = {
    "file": {
        "event_id": "/event_id",
        "event_time": GOOD_TIME,
        "src_ip": "coalesce(/src_ip, /c_ip, /srcip)",
        "dest_ip": "coalesce(/dest_ip, /s_ip, /dstip)",
        "user": "coalesce(/user, /cs_username)",
        "action": "coalesce(/http_method, /cs_method, /action)",
        "status": "coalesce(/status, /sc_status)",
        "url": "coalesce(/uri_path, /cs_uri_stem, /url)",
        "user_agent": "coalesce(/http_user_agent, /cs_user_agent, /agent)",
        "message": "coalesce(/signature, /form_data, /msg)",
    },
    "kafka": {
        "event_id": "/event_id",
        "event_time": GOOD_TIME,
        "src_ip": f"/client_ip[matchesRegex(., '{IP_REGEX}')]",
        "dest_ip": "/server_ip",
        "user": "/username",
        "action": "/method",
        "status": "/status",
        "url": "/path",
        "user_agent": "/agent",
        "message": "/form_data",
    },
    "database": {
        "event_id": "/event_id",
        "event_time": GOOD_TIME,
        "src_ip": f"/src_ip[matchesRegex(., '{IP_REGEX}')]",
        "dest_ip": "/dest_ip",
        "user": "/username",
        "action": "/result",
    },
}

# labels added to each source
TAGS = {
    "file": {"origin": "file", "dataset": "bots",
             "source_type": "${filename:substringBeforeLast('-')}",
             "category": "${filename:startsWith('suricata'):ifElse('ids_alert', "
                         "${filename:startsWith('fgt'):ifElse('firewall', 'web')})}"},
    "kafka": {"origin": "kafka", "dataset": "live", "source_type": "web", "category": "web"},
    "database": {"origin": "database", "dataset": "live", "source_type": "staff_login", "category": "login"},
}


def schema(required=()) -> str:
    fields = [{"name": n, "type": "string"} if n in required
              else {"name": n, "type": ["null", "string"], "default": None} for n in COMMON_FIELDS]
    return json.dumps({"type": "record", "name": "security_event", "fields": fields})


@dataclass
class Box:
    name: str
    type: str
    position: tuple
    exits: list
    properties: dict = field(default_factory=dict)
    closed: list = field(default_factory=list)   # exits that end here on purpose
    every: str = "0 sec"


def services(env: dict) -> dict:
    """Shared settings used by the boxes: name -> (type, properties). @name points to another service."""
    out = {"Output Grouping": "output-oneline"}
    return {
        "Read any JSON": ("JsonTreeReader", {"Schema Access Strategy": "infer-schema"}),
        "Read common JSON": ("JsonTreeReader", {"Schema Access Strategy": "schema-text-property",
                                                "Schema Text": schema()}),
        "Write same JSON": ("JsonRecordSetWriter", {"Schema Access Strategy": "inherit-record-schema", **out}),
        "Write common JSON": ("JsonRecordSetWriter", {
            "Schema Access Strategy": "schema-text-property", "Schema Text": schema(),
            "Suppress Null Values": "always-suppress", **out}),
        "Kafka": ("Kafka3ConnectionService", {
            "bootstrap.servers": "kafka:9092", "security.protocol": "PLAINTEXT"}),
        "Staff database": ("DBCPConnectionPool", {
            "Database Connection URL": "jdbc:postgresql://postgres:5432/staff",
            "Database Driver Class Name": "org.postgresql.Driver",
            "Database Driver Locations": "/opt/nifi/drivers/postgresql.jar",
            "Database User": "staff", "Password": env.get("POSTGRES_PASSWORD")}),
        "Company computers": ("DatabaseRecordLookupService", {
            "Database Connection Pooling Service": "@Staff database", "Table Name": "assets",
            "Lookup Key Column": "ip", "Lookup Value Columns": "asset_name,asset_importance",
            "Cache Size": "1000", "Cache Expiration": "5 mins"}),
        "Memory of seen events": ("MapCacheServer", {
            "Port": "4557", "Maximum Cache Entries": "500000", "Eviction Strategy": "First In, First Out",
            "Persistence Directory": "/opt/nifi/nifi-current/state/seen-events"}),
        "Seen events": ("MapCacheClientService", {"Server Hostname": "localhost", "Server Port": "4557"}),
    }


def boxes(env: dict | None = None) -> list[Box]:
    env = env or {}
    result = []

    def add(*args, **kwargs):
        result.append(Box(*args, **kwargs))

    x = {"file": 0, "kafka": 500, "database": 1000}
    add("Find attack files", "ListFile", (x["file"], 0), ["success"],
        {"Input Directory": "/data/ready", "File Filter": r".*\.json", "Minimum File Age": "5 sec"}, every="10 sec")
    add("Open attack files", "FetchFile", (x["file"], 220), ["success", "not.found", "permission.denied", "failure"])
    add("Read live web logs", "ConsumeKafka", (x["kafka"], 220), ["success", "parse failure"], {
        "Kafka Connection Service": "@Kafka", "Topics": "logs.live", "Group ID": "nifi",
        "auto.offset.reset": "earliest", "Processing Strategy": "RECORD", "Max Uncommitted Time": "1 sec",
        "Record Reader": "@Read any JSON", "Record Writer": "@Write same JSON"})
    add("Read staff logins", "QueryDatabaseTableRecord", (x["database"], 220), ["success"], {
        "Database Connection Pooling Service": "@Staff database", "Table Name": "login_feed",
        "Maximum-value Columns": "id", "Record Writer": "@Write same JSON"}, every="10 sec")
    for source, title in (("file", "attack files"), ("kafka", "web logs"), ("database", "staff logins")):
        add(f"Tag {title}", "UpdateAttribute", (x[source], 440), ["success"], TAGS[source])
        add(f"Rename fields of {title}", "UpdateRecord", (x[source], 660), ["success", "failure"], {
            "Record Reader": "@Read any JSON", "Record Writer": "@Write common JSON",
            "Replacement Value Strategy": "record-path-value",
            **{f"/{common}": path for common, path in MAPPINGS[source].items()}})

    common = {"Record Reader": "@Read common JSON", "Record Writer": "@Write common JSON"}
    add("Add labels", "UpdateRecord", (500, 960), ["success", "failure"], {
        **common, "Replacement Value Strategy": "literal-value",
        **{f"/{n}": f"${{{n}}}" for n in ("origin", "dataset", "category", "source_type")}})
    add("Hide passwords", "ReplaceText", (500, 1180), ["success", "failure"], {
        "Replacement Strategy": "Regex Replace", "Evaluation Mode": "Line-by-Line",
        "Search Value": PASSWORD_PATTERN, "Replacement Value": PASSWORD_REPLACEMENT})
    add("Check records", "ValidateRecord", (500, 1400), ["valid", "invalid", "failure"], {
        **common, "Schema Access Strategy": "schema-text-property",
        "Schema Text": schema(required=("event_id", "event_time", "src_ip")),
        "Validation Details Attribute Name": "reject.reason"})
    add("Remove duplicates", "DeduplicateRecord", (500, 1620),
        ["non-duplicate", "duplicate", "original", "failure"], {
            **common, "Deduplication Strategy": "multiple",
            "Distributed Map Cache Client": "@Seen events", "Cache Entry Identifier": "true",
            "Include Zero Record FlowFiles": "false", "event_id": "/event_id"},
        closed=["duplicate", "original"])
    add("Add computer details", "LookupRecord", (500, 1840), ["success", "failure"], {
        **common, "Lookup Service": "@Company computers", "Result RecordPath": "/",
        "Record Result Contents": "record-fields", "Routing Strategy": "route-to-success", "key": "/dest_ip"})
    add("Send to Splunk", "PutSplunkHTTP", (500, 2060), ["success", "failure"], {
        "Scheme": "http", "Hostname": "splunk", "HTTP Event Collector Port": "8088",
        "HTTP Event Collector Token": f"Splunk {env.get('SPLUNK_HEC_TOKEN')}",
        "Splunk Request Channel": "3f1c9a52-6a0e-4a55-9d0b-5a8f6f0d2b11",
        "Index": "security_logs", "Source Type": "seclog:json", "Source": "nifi",
        "Character Set": "UTF-8", "Content Type": "application/json"}, closed=["success"])

    add("Explain rejection", "UpdateAttribute", (1100, 1180), ["success"], {
        "reject.reason": "${reject.reason:replaceEmpty('The record could not be read')}",
        "origin": "${origin:replaceEmpty('kafka')}",
        "filename": "${origin:replaceEmpty('kafka')}-${uuid}.json"})
    add("Save rejected to Kafka", "PublishKafka", (1100, 1400), ["success", "failure"], {
        "Kafka Connection Service": "@Kafka", "Topic Name": "logs.rejected", "Transactions Enabled": "false",
        "Message Demarcator": "\n", "FlowFile Attribute Header Pattern": r"reject\.reason|origin"})
    add("Save rejected to folder", "PutFile", (1100, 1620), ["success", "failure"], {
        "Directory": "/data/rejected", "Conflict Resolution Strategy": "replace"})
    add("Report rejection", "ReplaceText", (1100, 1840), ["success", "failure"], {
        "Replacement Strategy": "Always Replace", "Evaluation Mode": "Entire text",
        "Replacement Value": '{"event_id":"${uuid}","event_time":"${now():format("yyyy-MM-dd\'T\'HH:mm:ss.SSS\'Z\'", "UTC")}",'
                             '"origin":"${origin}","category":"rejected","dataset":"live",'
                             '"message":"${reject.reason:escapeJson()}"}'})
    return result


# box, its exits, next box
LINKS = [
    ("Find attack files", ["success"], "Open attack files"),
    ("Open attack files", ["success"], "Tag attack files"),
    ("Open attack files", ["not.found", "permission.denied", "failure"], "Explain rejection"),
    ("Read live web logs", ["success"], "Tag web logs"),
    ("Read live web logs", ["parse failure"], "Explain rejection"),
    ("Read staff logins", ["success"], "Tag staff logins"),
    ("Tag attack files", ["success"], "Rename fields of attack files"),
    ("Tag web logs", ["success"], "Rename fields of web logs"),
    ("Tag staff logins", ["success"], "Rename fields of staff logins"),
    ("Rename fields of attack files", ["success"], "Add labels"),
    ("Rename fields of web logs", ["success"], "Add labels"),
    ("Rename fields of staff logins", ["success"], "Add labels"),
    ("Rename fields of attack files", ["failure"], "Explain rejection"),
    ("Rename fields of web logs", ["failure"], "Explain rejection"),
    ("Rename fields of staff logins", ["failure"], "Explain rejection"),
    ("Add labels", ["success"], "Hide passwords"),
    ("Add labels", ["failure"], "Explain rejection"),
    ("Hide passwords", ["success"], "Check records"),
    ("Hide passwords", ["failure"], "Explain rejection"),
    ("Check records", ["valid"], "Remove duplicates"),
    ("Check records", ["invalid", "failure"], "Explain rejection"),
    ("Remove duplicates", ["non-duplicate"], "Add computer details"),
    ("Remove duplicates", ["failure"], "Explain rejection"),
    ("Add computer details", ["success"], "Send to Splunk"),
    ("Add computer details", ["failure"], "Explain rejection"),
    ("Send to Splunk", ["failure"], "Send to Splunk"),
    ("Explain rejection", ["success"], "Save rejected to Kafka"),
    ("Save rejected to Kafka", ["success"], "Save rejected to folder"),
    ("Save rejected to Kafka", ["failure"], "Save rejected to Kafka"),
    ("Save rejected to folder", ["success"], "Report rejection"),
    ("Save rejected to folder", ["failure"], "Save rejected to folder"),
    ("Report rejection", ["success"], "Send to Splunk"),
    ("Report rejection", ["failure"], "Report rejection"),
]

SIGNS = [
    ("SOURCE 1: files\nReal attack logs (BOTS v1)", (0, -110), "#e8d5b5"),
    ("SOURCE 2: Kafka\nLive web logs", (500, 110), "#bcd9ea"),
    ("SOURCE 3: database\nStaff logins (PostgreSQL)", (1000, 110), "#c5e3c8"),
    ("CLEAN AND DELIVER\nOne path for all three sources", (120, 960), "#e3e3e3"),
    ("REJECTED\nKept with the reason", (1100, 1070), "#f0c4c4"),
]


def version() -> str:
    """Changes whenever the flow in this file changes. Saved in NiFi, so an old flow is noticed and replaced."""
    text = repr((services({}), boxes(), LINKS, SIGNS))
    return "version " + hashlib.sha256(text.encode()).hexdigest()[:12]


class NiFi:
    def __init__(self, port: str, user: str, password: str):
        import requests
        import urllib3
        urllib3.disable_warnings()
        self.base = f"https://localhost:{port}/nifi-api"
        self.http = requests.Session()
        self.http.verify = False  # NiFi makes its own certificate; this only ever talks to localhost.
        for _ in range(30):  # NiFi opens its port a little before it can answer.
            try:
                reply = self.http.post(f"{self.base}/access/token", timeout=60,
                                       data={"username": user, "password": password})
                if reply.status_code < 500 and reply.status_code != 409:
                    break
            except requests.ConnectionError:
                reply = None
            time.sleep(10)
        if reply is None:
            raise SystemExit("NiFi does not answer. Check it with: docker compose logs --tail 25 nifi")
        if reply.status_code != 201:
            raise SystemExit(f"NiFi login failed ({reply.status_code}): {reply.text}")
        self.http.headers["Authorization"] = f"Bearer {reply.text}"

    def call(self, method: str, path: str, **kwargs) -> dict:
        reply = self.http.request(method, self.base + path, timeout=60, **kwargs)
        if not reply.ok:
            raise SystemExit(f"NiFi refused {method} {path} ({reply.status_code}):\n{reply.text}")
        return reply.json() if reply.content else {}


def wait(check, what: str, seconds: int = 90):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(1)
    raise SystemExit(f"Waited too long for: {what}")


def set_services(nifi: NiFi, group: str, state: str):
    nifi.call("PUT", f"/flow/process-groups/{group}/controller-services", json={"id": group, "state": state})

    waiting = []

    def ready():
        found = nifi.call("GET", f"/flow/process-groups/{group}/controller-services?includeAncestorGroups=false")
        waiting[:] = [s["component"] for s in found["controllerServices"] if s["component"]["state"] != state]
        return not waiting
    try:
        wait(ready, f"services to become {state}")
    except SystemExit as error:  # NiFi waits silently for a service with a wrong setting, so say which one.
        details = "\n".join(f"  {c['name']} is {c['state']}: {'; '.join(c.get('validationErrors') or ['no reason given'])}"
                            for c in waiting)
        raise SystemExit(f"{error}\n{details}")


def remove_old(nifi: NiFi, root: str):
    for old in nifi.call("GET", f"/process-groups/{root}/process-groups")["processGroups"]:
        if old["component"]["name"] != GROUP:
            continue
        group = old["id"]
        print("Removing the old flow...")
        nifi.call("PUT", f"/flow/process-groups/{group}", json={"id": group, "state": "STOPPED"})

        def stopped():
            status = nifi.call("GET", f"/flow/process-groups/{group}/status")
            return status["processGroupStatus"]["aggregateSnapshot"]["activeThreadCount"] == 0
        wait(stopped, "boxes to stop")
        queued = nifi.call("GET", f"/flow/process-groups/{group}/status")
        waiting = queued["processGroupStatus"]["aggregateSnapshot"]["flowFilesQueued"]
        if waiting and "--drop-waiting" not in sys.argv:
            nifi.call("PUT", f"/flow/process-groups/{group}", json={"id": group, "state": "RUNNING"})
            raise SystemExit(f"{waiting} batches are still being processed. Try again in a minute, "
                             "or add --drop-waiting to delete them.")
        if waiting:
            drop = nifi.call("POST", f"/process-groups/{group}/empty-all-connections-requests")["dropRequest"]
            path = f"/process-groups/{group}/empty-all-connections-requests/{drop['id']}"
            wait(lambda: nifi.call("GET", path)["dropRequest"]["finished"], "queues to empty")
            nifi.call("DELETE", path)
        set_services(nifi, group, "DISABLED")
        version = nifi.call("GET", f"/process-groups/{group}")["revision"]["version"]
        nifi.call("DELETE", f"/process-groups/{group}?version={version}")


def find_types(nifi: NiFi) -> dict:
    """Short class name -> full type and bundle, for every component in this NiFi."""
    found = {}
    for path, key in (("/flow/processor-types", "processorTypes"),
                      ("/flow/controller-service-types", "controllerServiceTypes")):
        for item in nifi.call("GET", path)[key]:
            found[item["type"].rsplit(".", 1)[1]] = {"type": item["type"], "bundle": item["bundle"]}
    return found


def deploy(nifi: NiFi, env: dict) -> str:
    new = {"revision": {"version": 0}}
    root = nifi.call("GET", "/flow/process-groups/root")["processGroupFlow"]["id"]
    remove_old(nifi, root)
    types = find_types(nifi)
    group = nifi.call("POST", f"/process-groups/{root}/process-groups", json={
        **new, "component": {"name": GROUP, "comments": version(), "position": {"x": 0, "y": 0}}})["id"]

    ids = {}

    def fill(properties: dict) -> dict:
        return {k: ids[v[1:]] if isinstance(v, str) and v.startswith("@") else v for k, v in properties.items()}

    for name, (kind, properties) in services(env).items():
        ids[name] = nifi.call("POST", f"/process-groups/{group}/controller-services", json={
            **new, "component": {**types[kind], "name": name, "properties": fill(properties)}})["id"]
    all_boxes = boxes(env)
    for box in all_boxes:
        ids[box.name] = nifi.call("POST", f"/process-groups/{group}/processors", json={
            **new, "component": {**types[box.type], "name": box.name,
                                 "position": {"x": box.position[0], "y": box.position[1]},
                                 "config": {"properties": fill(box.properties), "schedulingPeriod": box.every,
                                            "autoTerminatedRelationships": box.closed}}})["id"]
    for start, exits, end in LINKS:
        nifi.call("POST", f"/process-groups/{group}/connections", json={**new, "component": {
            "source": {"id": ids[start], "groupId": group, "type": "PROCESSOR"},
            "destination": {"id": ids[end], "groupId": group, "type": "PROCESSOR"},
            "selectedRelationships": exits,
            "bends": [{"x": 380, "y": 2160}, {"x": 380, "y": 2110}] if start == end == "Send to Splunk" else []}})
    for text, (left, top), color in SIGNS:
        nifi.call("POST", f"/process-groups/{group}/labels", json={**new, "component": {
            "label": text, "position": {"x": left, "y": top}, "width": 350, "height": 90,
            "style": {"background-color": color, "font-size": "16px"}}})

    set_services(nifi, group, "ENABLED")

    def checked():
        found = nifi.call("GET", f"/process-groups/{group}/processors")["processors"]
        return all(p["component"]["validationStatus"] != "VALIDATING" for p in found)
    wait(checked, "NiFi to check the boxes")
    problems = [f"  {p['component']['name']}: {error}"
                for p in nifi.call("GET", f"/process-groups/{group}/processors")["processors"]
                for error in p["component"].get("validationErrors") or []]
    if problems:
        raise SystemExit("The flow was built but not started. NiFi reports:\n" + "\n".join(problems))
    nifi.call("PUT", f"/flow/process-groups/{group}", json={"id": group, "state": "RUNNING"})
    return group


def without_secrets(flow: dict, env: dict) -> str:
    """NiFi exports the Splunk token as plain text, so every secret is replaced before saving."""
    text = json.dumps(flow, indent=1)
    for key in ("SPLUNK_HEC_TOKEN", "POSTGRES_PASSWORD", "NIFI_PASSWORD", "SPLUNK_PASSWORD"):
        if env.get(key):
            text = text.replace(env[key], f"SET_{key}_HERE")
    return text


def report(nifi: NiFi, group: str) -> list[str]:
    """What each box did in the last five minutes, where data is waiting, and NiFi's error messages."""
    now = nifi.call("GET", f"/flow/process-groups/{group}/status")["processGroupStatus"]["aggregateSnapshot"]
    lines = [f"{'box':32}{'state':10}{'in':>6}{'out':>6}"]
    for item in now["processorStatusSnapshots"]:
        box = item.get("processorStatusSnapshot")
        if box:
            lines.append(f"{box['name']:32}{box['runStatus']:10}{box['flowFilesIn']:>6}{box['flowFilesOut']:>6}")
    for item in now["connectionStatusSnapshots"]:
        link = item.get("connectionStatusSnapshot")
        if link and link["flowFilesQueued"]:
            lines.append(f"waiting  {link['sourceName']} -> {link['destinationName']}: {link['flowFilesQueued']}")
    for item in nifi.call("GET", "/flow/bulletin-board?limit=20")["bulletinBoard"]["bulletins"]:
        note = item.get("bulletin")
        if note:
            lines.append(f"{note['level']}  {note.get('sourceName')}: {note['message'][:600]}")
    return lines


def find_running(nifi: NiFi) -> str | None:
    root = nifi.call("GET", "/flow/process-groups/root")["processGroupFlow"]["id"]
    for group in nifi.call("GET", f"/process-groups/{root}/process-groups")["processGroups"]:
        found = group["component"]
        if found["name"] == GROUP and group["runningCount"] and found.get("comments") == version():
            return group["id"]
    return None


def main():
    sys.path.insert(0, str(ROOT / "scripts"))
    from common import settings
    env = settings()
    if not (ROOT / "drivers" / "postgresql.jar").exists():
        raise SystemExit("The database driver is missing. Run: python scripts/setup_project.py")
    nifi = NiFi(env["NIFI_PORT"], env["NIFI_USER"], env["NIFI_PASSWORD"])
    group = find_running(nifi) if "--if-missing" in sys.argv else None
    if group:
        print("The flow is already running.")
    else:
        group = deploy(nifi, env)
        time.sleep(20)  # give the boxes time to do something worth reporting
    flow = nifi.call("GET", f"/process-groups/{group}/download")
    (ROOT / "nifi" / "flow.json").write_text(without_secrets(flow, env), encoding="utf-8")
    print("\n".join(report(nifi, group)))
    print(f"The flow is running. Open https://localhost:{env['NIFI_PORT']}/nifi")


if __name__ == "__main__":
    main()
