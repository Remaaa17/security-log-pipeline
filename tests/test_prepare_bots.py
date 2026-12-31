import gzip
import io
import json
from datetime import datetime, timedelta, timezone

import pytest

import prepare_bots as pb

START = datetime(2016, 8, 10, tzinfo=timezone.utc)
END = START + timedelta(days=1)


def http(second=0, day=10, **extra):
    return {"result": {"_time": f"2016-08-{day}T21:46:{second:02d}.000+0000", "_raw": json.dumps(
        {"src_ip": "23.22.63.114", "dest_ip": "192.168.250.70", "http_method": "POST",
         "uri_path": "/joomla/administrator/index.php", "status": 303,
         "form_data": "username=admin&passwd=batman", **extra})}}


def run(tmp_path, rows, max_bytes=10**6, sourcetype="stream-http"):
    src = tmp_path / f"botsv1.{sourcetype}.json.gz"
    with gzip.open(src, "wt") as f:
        f.writelines((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows)
    out = tmp_path / "ready"
    return pb.prepare(src, out, START, END, max_bytes), out


def read(out):
    return [json.loads(line) for p in sorted(out.glob("*.json")) for line in p.read_text().splitlines()]


def test_keeps_the_attack_day_and_survives_broken_lines(tmp_path):
    summary, out = run(tmp_path, [http(1), "{broken", http(2, day=12), http(3)])
    assert (summary.kept, summary.skipped_bad, summary.skipped_time) == (2, 1, 1)
    first = read(out)[0]
    assert first["time"] == "2016-08-10T21:46:01.000Z"
    assert first["src_ip"] == "23.22.63.114" and first["sourcetype"] == "stream-http"
    assert list(out.glob("*.json"))[0].name == "stream-http-0001.json"


def test_repeated_events_are_counted_once_with_a_stable_id(tmp_path):
    summary, out = run(tmp_path, [http(1), http(1), http(2)])
    ids = [e["event_id"] for e in read(out)]
    assert summary.kept == 2 and summary.duplicates == 1 and len(set(ids)) == 2
    (tmp_path / "again").mkdir()
    _, out2 = run(tmp_path / "again", [http(1)])
    assert read(out2)[0]["event_id"] == ids[0]


def test_never_passes_the_size_limit(tmp_path):
    summary, out = run(tmp_path, [http(i, n=i) for i in range(50)], max_bytes=3000)
    size = sum(p.stat().st_size for p in out.glob("*.json"))
    assert size == summary.bytes_written <= 3000 and summary.limit_reached and summary.kept > 0


def test_half_written_files_are_never_visible(tmp_path):
    _, out = run(tmp_path, [http(1)])
    assert [p.suffix for p in out.iterdir()] == [".json"]


def test_reads_firewall_and_iis_raw_text():
    fgt = pb.flatten({"_raw": 'date=2016-08-10 srcip=40.80.148.42 dstip=192.168.250.70 action="blocked" msg="web attack"'})
    assert fgt["srcip"] == "40.80.148.42" and fgt["msg"] == "web attack"
    iis = pb.flatten({"_raw": "2016-08-10 21:46:01 192.168.250.70 GET /index.php - 80 - 40.80.148.42 Mozilla/5.0 - 404 0 2 15"})
    assert iis["c_ip"] == "40.80.148.42" and iis["sc_status"] == "404" and iis["cs_uri_stem"] == "/index.php"


def test_understands_the_time_styles_splunk_exports():
    expected = datetime(2016, 8, 10, 21, 46, 1, tzinfo=timezone.utc)
    for text in ("2016-08-10T21:46:01.000+0000", "2016-08-10 21:46:01.000 UTC",
                 "2016-08-10T15:46:01.000-06:00", "2016-08-10T21:46:01Z", "1470865561", 1470865561.0):
        assert pb.parse_time(text) == expected, text
    assert pb.parse_time("yesterday") is None


def test_finds_the_time_when_date_and_time_are_apart():
    event = pb.flatten({"_raw": "date=2016-08-10 time=21:46:01 srcip=40.80.148.42"})
    assert pb.find_time(event) == datetime(2016, 8, 10, 21, 46, 1, tzinfo=timezone.utc)


def test_layout_report_shows_the_fields_that_were_understood(tmp_path):
    run(tmp_path, [http(1)])
    text = pb.layout(tmp_path / "botsv1.stream-http.json.gz")
    assert "2016-08-10 21:46:01" in text and "'src_ip': '23.22.63.114'" in text


def test_a_very_large_download_is_refused():
    pb.check_size(2 * 2**30)
    with pytest.raises(SystemExit, match="too large"):
        pb.check_size(9 * 2**30)


def test_a_broken_download_continues_where_it_stopped(tmp_path, monkeypatch):
    content = b"0123456789" * 50
    asked = []

    class Reply(io.BytesIO):
        status = 206

    def fake_open(request, timeout):
        start = int(request.headers["Range"].removeprefix("bytes=").rstrip("-"))
        asked.append(start)
        if len(asked) == 1:
            return Reply(content[:200])          # the connection drops early
        if len(asked) == 2:
            raise OSError("no internet")
        return Reply(content[start:])

    monkeypatch.setattr(pb.urllib.request, "urlopen", fake_open)
    monkeypatch.setattr(pb.time, "sleep", lambda _: None)
    target = tmp_path / "file.gz"
    pb.fetch("https://example.com/f", target, len(content))
    assert target.read_bytes() == content and asked == [0, 200, 200]
    assert not list(tmp_path.glob("*.part"))


def test_reads_the_time_zone_used_in_the_real_files(tmp_path):
    assert pb.parse_time("2016-08-24 10:37:13.000 MDT") == datetime(2016, 8, 24, 16, 37, 13, tzinfo=timezone.utc)
    row = {"preview": False, "result": {
        "c_ip": "40.80.148.42", "cs_User_Agent": "Mozilla/5.0", "cs_method": "GET", "cs_uri_stem": "/", "s_ip": "192.168.250.70",
        "sc_status": "416", "date": "2016-08-10", "time": "16:37:13", "_time": "2016-08-10 10:37:13.000 MDT",
        "_raw": "2016-08-10 16:37:13 192.168.250.70 GET / - 80 - 40.80.148.42 Mozilla/5.0 - 416 0 0 0"}}
    summary, out = run(tmp_path, [row], sourcetype="iis")
    event = read(out)[0]
    assert summary.kept == 1 and event["time"] == "2016-08-10T16:37:13.000Z"
    assert "cs_username" not in event  # IIS writes "-" for "nothing"


def test_repairs_broken_escape_characters(tmp_path):
    good = json.dumps({"result": {"_time": "2016-08-10 16:21:19.144 MDT", "src_ip": "1.2.3.4", "http_method": "GET",
                                  "uri_path": "/joomla/images/imnotbatman.jpg", "form_data": "price=5 and C:\\temp"}})
    summary, out = run(tmp_path, [good.replace("price=5", "price=\\$5")])
    event = read(out)[0]
    assert summary.skipped_bad == 0 and event["time"] == "2016-08-10T22:21:19.144Z"
    assert "$5 and C:\\temp" in event["form_data"]


def test_a_broken_inner_line_does_not_lose_the_event(tmp_path):
    row = {"result": {"_time": "2016-08-10 16:21:19.144 MDT", "src_ip": "1.2.3.4", "_raw": "{cut off"}}
    assert run(tmp_path, [row])[0].kept == 1


def test_only_real_warnings_are_kept_from_suricata(tmp_path):
    def row(kind, **more):
        return {"result": {"_time": "2016-08-10 15:40:00.000 MDT", "event_type": kind, "src_ip": "40.80.148.42", **more}}
    summary, out = run(tmp_path, [row("dns"), row("flow"), row("alert", signature="ET SCAN test")], sourcetype="suricata")
    assert (summary.kept, summary.skipped_other) == (1, 2) and read(out)[0]["signature"] == "ET SCAN test"


def test_firewall_action_is_not_hidden_by_its_connection_type(tmp_path):
    row = {"result": {"_time": "2016-08-10 15:40:00.000 MDT", "srcip": "1.2.3.4", "http_method": "direct", "action": ["blocked", "blocked"]}}
    event = read(run(tmp_path, [row], sourcetype="fgt_utm")[1])[0]
    assert event["action"] == "blocked" and "http_method" not in event


def test_loading_uses_finished_files_and_never_repeats_one(tmp_path):
    raw, ready = tmp_path / "raw", tmp_path / "ready"
    raw.mkdir(), ready.mkdir()
    (raw / "botsv1.iis.json.gz").touch()
    (raw / "botsv1.fgt_utm.json.gz").touch()
    (raw / "botsv1.suricata.json.gz.part").touch()
    (ready / "iis-0001.json").touch()
    assert pb.to_prepare(raw, ready) == ["fgt_utm"]


def test_other_suricata_events_are_skipped_without_reading_them_fully(tmp_path, monkeypatch):
    seen = []
    real = pb.read_json
    monkeypatch.setattr(pb, "read_json", lambda line: seen.append(line) or real(line))
    rows = ['{"result":{"_time":"2016-08-10 15:40:00.000 MDT","event_type":"dns"}}'] * 5
    rows.append('{"result":{"_time":"2016-08-10 15:40:00.000 MDT","event_type":"alert","src_ip":"1.1.1.1"}}')
    summary, _ = run(tmp_path, rows, sourcetype="suricata")
    assert (summary.kept, summary.skipped_other, len(seen)) == (1, 5, 1)
