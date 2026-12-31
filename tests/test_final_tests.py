import final_tests as ft


def alerts(**counts):
    return {"entry": [{"name": k.replace("_", " "), "content": {"triggered_alert_count": v}} for k, v in counts.items()]}


def test_counts_only_new_alerts():
    before, after = alerts(Password_guessing=4), alerts(Password_guessing=4, Website_scanning=2)
    assert ft.new_alerts(before, after) == {"Password guessing": 0, "Website scanning": 2}


def test_nothing_missing_means_every_source_balances():
    sent = {"file": 10, "kafka": 5, "database": 2}
    assert ft.missing(sent, {"file": 9, "kafka": 5, "database": 2}, {"file": 1}) == {}
    assert ft.missing(sent, {"file": 9, "kafka": 4, "database": 3}, {"file": 1}) == {"kafka": 1, "database": -1}
