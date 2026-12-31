import json

from show_sources import QUERIES, file_table, first_record


def test_counts_records_and_shows_one(tmp_path):
    (tmp_path / "iis-0001.json").write_text("".join(json.dumps({"c_ip": f"1.1.1.{n}"}) + "\n" for n in range(3)), encoding="utf-8")
    assert file_table(tmp_path).splitlines()[1].split()[:2] == ["iis-0001.json", "3"]
    assert first_record(tmp_path) == "  c_ip: 1.1.1.0"


def test_no_files_yet(tmp_path):
    assert "load_attack_logs" in first_record(tmp_path)


def test_only_reads():
    assert all(sql.startswith("SELECT") for _, sql in QUERIES)
