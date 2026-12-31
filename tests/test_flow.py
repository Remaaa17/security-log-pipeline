import json
import re

import pytest

import deploy_flow as df


def test_every_source_supplies_the_needed_fields():
    assert set(df.MAPPINGS) == {"file", "kafka", "database"}
    for source, mapping in df.MAPPINGS.items():
        assert {"event_id", "event_time", "src_ip"} <= set(mapping), source
        assert set(mapping) <= set(df.COMMON_FIELDS), source
        assert {"origin", "category", "dataset", "source_type"} <= set(df.TAGS[source]), source


def test_file_mapping_covers_all_four_attack_logs():
    assert all(n in df.MAPPINGS["file"]["src_ip"] for n in ("/src_ip", "/c_ip", "/srcip"))


def test_passwords_are_hidden():
    def mask(text):
        return re.sub(df.PASSWORD_PATTERN, df.PASSWORD_REPLACEMENT.replace("$1", r"\1"), text)
    assert mask("passwd=batman&x=1") == "passwd=***&x=1"
    line = json.dumps({"message": "username=a&Password=b%40t&go=1", "url": "/login"})
    assert json.loads(mask(line)) == {"message": "username=a&Password=***&go=1", "url": "/login"}


def test_time_check_accepts_only_the_agreed_format():
    assert re.fullmatch(df.TIME_REGEX, "2016-08-10T21:46:00.000Z")
    assert not re.fullmatch(df.TIME_REGEX, "10/08/2016 21:46")


def test_required_fields_are_enforced():
    fields = {f["name"]: f["type"] for f in json.loads(df.schema(required=("event_time", "src_ip")))["fields"]}
    assert fields["src_ip"] == "string" and fields["user"] == ["null", "string"]


def test_every_box_exit_is_connected_or_closed():
    boxes = {b.name: b for b in df.boxes()}
    used = {name: set(b.closed) for name, b in boxes.items()}
    for start, exits, end in df.LINKS:
        assert start in boxes and end in boxes
        assert not used[start] & set(exits), start
        used[start] |= set(exits)
    for name, box in boxes.items():
        assert used[name] == set(box.exits), name


def test_problems_go_to_rejected_and_failed_deliveries_are_retried():
    links = {(a, r): b for a, exits, b in df.LINKS for r in exits}
    assert links["Check records", "invalid"] == "Explain rejection"
    assert links["Read live web logs", "parse failure"] == "Explain rejection"
    assert links["Send to Splunk", "failure"] == "Send to Splunk"


class FakeNiFi:
    """Answers like NiFi, and remembers what was created."""

    def __init__(self, queued=0, errors=()):
        self.created, self.states, self.deleted = [], [], []
        self.queued, self.errors, self.old = queued, list(errors), []

    def call(self, method, path, json=None, **_):
        if path == "/flow/process-groups/root":
            return {"processGroupFlow": {"id": "root"}}
        if path == "/process-groups/root/process-groups" and method == "GET":
            return {"processGroups": self.old}
        if path.endswith("-types"):
            kinds = [b.type for b in df.boxes()] + [t for t, _ in df.services({}).values()]
            key = "processorTypes" if "processor" in path else "controllerServiceTypes"
            return {key: [{"type": f"org.apache.{k}", "bundle": {}} for k in kinds]}
        if path.endswith("/status"):
            return {"processGroupStatus": {"aggregateSnapshot": {"activeThreadCount": 0, "flowFilesQueued": self.queued}}}
        if method == "GET" and "controller-services" in path:
            return {"controllerServices": [{"component": {"state": self.states[-1]}}]}
        if method == "GET" and path.endswith("/processors"):
            return {"processors": [{"component": {"name": "x", "validationStatus": "VALID", "validationErrors": self.errors}}]}
        if method == "GET":
            return {"revision": {"version": 4}}
        if method == "PUT":
            self.states.append(json["state"])
            return {}
        if method == "DELETE":
            self.deleted.append(path)
            return {}
        self.created.append((path, json))
        return {"id": f"id{len(self.created)}"}


def test_deploy_creates_every_box_and_starts_the_flow():
    nifi = FakeNiFi()
    df.deploy(nifi, {})
    count = {end: sum(p.endswith(end) for p, _ in nifi.created) for end in ("processors", "connections", "controller-services")}
    assert count == {"processors": len(df.boxes()), "connections": len(df.LINKS), "controller-services": len(df.services({}))}
    for _, body in nifi.created:
        assert "@" not in json.dumps(body["component"].get("properties", {}))
    assert nifi.states[-1] == "RUNNING"


def test_deploy_replaces_the_old_flow_but_never_drops_waiting_data():
    old = [{"id": "old", "component": {"name": df.GROUP}}, {"id": "mine", "component": {"name": "My other flow"}}]
    nifi = FakeNiFi()
    nifi.old = old
    df.deploy(nifi, {})
    assert nifi.deleted == ["/process-groups/old?version=4"]
    busy = FakeNiFi(queued=3)
    busy.old = old
    with pytest.raises(SystemExit, match="still being processed"):
        df.deploy(busy, {})
    assert busy.deleted == [] and busy.states[-1] == "RUNNING"


def test_a_faulty_flow_is_reported_and_not_started():
    nifi = FakeNiFi(errors=["Topic is missing"])
    with pytest.raises(SystemExit, match="Topic is missing"):
        df.deploy(nifi, {})
    assert "RUNNING" not in nifi.states


def test_reader_uses_the_exact_nifi_value():
    assert df.services({})["Read any JSON"][1]["Schema Access Strategy"] == "infer-schema"


def test_a_faulty_service_is_named(monkeypatch):
    ticks = iter(range(0, 10_000, 60))
    monkeypatch.setattr(df.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(df.time, "sleep", lambda _: None)

    class Stuck:
        def call(self, method, path, **_):
            return {"controllerServices": [
                {"component": {"name": "Kafka", "state": "ENABLED", "validationErrors": []}},
                {"component": {"name": "Reader", "state": "ENABLING", "validationErrors": ["bad value"]}}]}

    with pytest.raises(SystemExit, match="Reader .*ENABLING.*bad value"):
        df.set_services(Stuck(), "g", "ENABLED")


def test_the_exported_flow_never_contains_a_secret():
    env = {"SPLUNK_HEC_TOKEN": "tok-123", "POSTGRES_PASSWORD": "pw-456"}
    text = df.without_secrets({"a": "Splunk tok-123", "b": {"c": "pw-456"}, "d": "ok"}, env)
    assert "tok-123" not in text and "pw-456" not in text and json.loads(text)["d"] == "ok"


def test_report_shows_waiting_data_and_error_messages():
    class Live:
        def call(self, method, path, **_):
            if "bulletin" in path:
                return {"bulletinBoard": {"bulletins": [
                    {"bulletin": {"sourceName": "Read live web logs", "level": "ERROR", "message": "no topic"}}, {"canRead": False}]}}
            return {"processGroupStatus": {"aggregateSnapshot": {
                "processorStatusSnapshots": [{"processorStatusSnapshot": {
                    "name": "Read live web logs", "runStatus": "Running", "flowFilesIn": 0, "flowFilesOut": 2}}],
                "connectionStatusSnapshots": [{"connectionStatusSnapshot": {
                    "sourceName": "A", "destinationName": "B", "flowFilesQueued": 7}}]}}}
    text = "\n".join(df.report(Live(), "g"))
    assert "Read live web logs" in text and "no topic" in text and "A -> B: 7" in text


def test_kafka_connection_is_plain_like_the_docker_listener():
    assert df.services({})["Kafka"][1]["security.protocol"] == "PLAINTEXT"


def test_a_running_flow_is_kept_only_if_it_is_the_newest_version():
    class Live:
        comments = ""

        def call(self, method, path, **_):
            if path == "/flow/process-groups/root":
                return {"processGroupFlow": {"id": "root"}}
            return {"processGroups": [{"id": "g", "runningCount": 9,
                                       "component": {"name": df.GROUP, "comments": self.comments}}]}
    nifi = Live()
    assert df.find_running(nifi) is None
    nifi.comments = df.version()
    assert df.find_running(nifi) == "g"
