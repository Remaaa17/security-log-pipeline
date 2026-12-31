from check_counts import alert_lines, compare


def test_shows_ok_missing_and_extra():
    lines = compare({"file": 10, "kafka": 10, "database": 1}, {"file": 9, "kafka": 7, "database": 2}, {"file": 1, "kafka": 1})
    assert lines[1].endswith("OK") and lines[2].endswith("2 missing") and lines[3].endswith("1 extra")


def test_lists_fired_alerts_without_the_total_row():
    reply = {"entry": [{"name": "-", "content": {"triggered_alert_count": 3}},
                       {"name": "Password guessing", "content": {"triggered_alert_count": 3}}]}
    assert alert_lines(reply) == ["  Password guessing: 3"]
    assert alert_lines({"entry": []}) == ["  none yet"]
