import trace_record as tr


class FakeNiFi:
    def __init__(self):
        self.calls = []

    def call(self, method, path, **kwargs):
        self.calls.append((method, path))
        if path == "/provenance" and method == "POST":
            self.search = kwargs["json"]["provenance"]["request"]
            return {"provenance": {"id": "P", "finished": False}}
        if path == "/provenance/P" and method == "GET":
            return {"provenance": {"id": "P", "finished": True,
                                   "results": {"provenanceEvents": [{"eventId": 7}, {"eventId": 9}]}}}
        if path.startswith("/provenance-events/"):
            number = int(path.rsplit("/", 1)[1])
            origin = "database" if number == 7 else "kafka"
            return {"provenanceEvent": {"eventId": number, "flowFileUuid": "u", "eventType": "SEND" if number == 9 else "RECEIVE",
                                        "componentName": {9: "Send to Splunk", 3: "Read live web logs"}.get(number, "x"),
                                        "attributes": [{"name": "origin", "value": origin}]}}
        if method == "POST":
            return {"lineage": {"id": "L", "finished": False}}
        if method == "GET":
            return {"lineage": {"id": "L", "finished": True, "results": {"nodes": [
                {"id": "9", "type": "EVENT", "millis": 200}, {"id": "u", "type": "FLOWFILE", "millis": 100},
                {"id": "3", "type": "EVENT", "millis": 100}]}}}
        return {}


def test_finds_a_kafka_record_and_lists_its_steps_in_order():
    nifi = FakeNiFi()
    steps = tr.steps(nifi, "send", "kafka")
    assert [s["componentName"] for s in steps] == ["Read live web logs", "Send to Splunk"]
    assert ("DELETE", "/provenance/lineage/L") in nifi.calls and ("DELETE", "/provenance/P") in nifi.calls
    assert nifi.search["searchTerms"]["ProcessorID"]["value"] == "send"
    assert nifi.search["searchTerms"]["EventType"]["value"] == "SEND"


def test_first_line_is_shown_nicely():
    assert '"src_ip": "1.2.3.4"' in tr.pretty('{"src_ip":"1.2.3.4"}\n{"src_ip":"5.6.7.8"}')
    assert tr.pretty("not json") == "not json"
    assert '"a": 1' in tr.pretty('[{"a":1}]')


def test_follows_the_parent_batch_back_to_the_source_and_stops_at_splunk():
    events = {1: ("p", "RECEIVE", "Read live web logs", []), 2: ("p", "FORK", "Remove duplicates", ["p"]),
              3: ("u", "FORK", "Remove duplicates", ["p"]), 4: ("u", "SEND", "Send to Splunk", []),
              5: ("u", "DROP", "Send to Splunk", [])}

    class Split:
        def call(self, method, path, **kwargs):
            if path == "/provenance":
                return {"provenance": {"id": "P", "finished": True, "results": {"provenanceEvents": [{"eventId": 4}]}}}
            if path.startswith("/provenance-events/"):
                number = int(path.rsplit("/", 1)[1])
                uuid, kind, box, parents = events[number]
                return {"provenanceEvent": {"eventId": number, "flowFileUuid": uuid, "eventType": kind, "componentName": box,
                                            "parentUuids": parents, "attributes": [{"name": "origin", "value": "kafka"}]}}
            if path == "/provenance/lineage":
                wanted = kwargs["json"]["lineage"]["request"]["uuid"]
                ids = [n for n, e in events.items() if e[0] == wanted]
                return {"lineage": {"id": "L", "finished": True, "results": {
                    "nodes": [{"id": str(n), "type": "EVENT", "millis": n} for n in ids]}}}
            return {}

    assert [s["eventId"] for s in tr.steps(Split(), "send", "kafka")] == [1, 2, 3, 4]
