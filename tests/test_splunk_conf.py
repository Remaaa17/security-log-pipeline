import configparser
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import deploy_flow

APP = Path(__file__).resolve().parents[1] / "splunk/seclog_app/default"


def conf(name):
    parser = configparser.RawConfigParser(strict=True)
    parser.optionxform = str
    parser.read(APP / name)
    return parser


def test_2016_events_keep_their_date_and_are_not_deleted():
    props = conf("props.conf")["seclog:json"]
    assert props["MAX_DAYS_AGO"] == "5000" and props["TZ"] == "UTC"
    assert props["SHOULD_LINEMERGE"] == "false" and props["KV_MODE"] == "json"
    assert "event_time" in props["TIME_PREFIX"]
    assert conf("indexes.conf")["security_logs"]["frozenTimePeriodInSecs"] == "630720000"


def test_alert_rules():
    searches = conf("savedsearches.conf")
    guessing = searches["Password guessing"]
    scanning = searches["Website scanning"]
    for alert in (guessing, scanning):
        assert "dataset=live" in alert["search"]
        assert alert["cron_schedule"] == "* * * * *" and alert["dispatch.earliest_time"] == "-5m"
    assert "failed_logins>=5" in guessing["search"]
    assert "category=web" in guessing["search"] and "category=login" in guessing["search"]
    assert "status=404" in scanning["search"] and "missing_pages>=20" in scanning["search"]


def test_dashboards_are_valid_and_have_the_promised_panels():
    wanted = {"investigation.xml": ["Attack timeline", "Top attackers", "Login attempts", "Suricata warnings", "Most targeted pages"],
              "live.xml": ["Events per minute by source", "Failed logins", "Attacks on important computers", "Errors",
                           "Suspicious addresses", "Rejected records"]}
    for name, titles in wanted.items():
        root = ET.parse(APP / "data/ui/views" / name).getroot()
        found = " | ".join(t.text for t in root.iter("title"))
        for title in titles:
            assert title in found, (name, title)


def test_searches_use_only_known_fields():
    texts = [s["search"] for n, s in conf("savedsearches.conf").items() if n != "DEFAULT"]
    for page in (APP / "data/ui/views").glob("*.xml"):
        texts += [q.text for q in ET.parse(page).getroot().iter("query")]
    known = set(deploy_flow.COMMON_FIELDS) | {"index"}
    for text in texts:
        base = text.split("|")[0]
        assert set(re.findall(r"(\w+)\s*(?:!=|=)", base)) <= known, base
