import re

import deploy_flow
import investigate


def test_searches_look_only_at_the_attack_data_and_known_fields():
    known = set(deploy_flow.COMMON_FIELDS) | {"index"}
    for title, search in investigate.SEARCHES.items():
        base = search.split("|")[0]
        assert "index=security_logs" in base and ("dataset=bots" in base or "Passwords" in title), title
        assert set(re.findall(r"(\w+)=", re.sub(r'"[^"]*"', '""', base))) <= known, title


def test_rows_are_shown_as_a_simple_table():
    text = investigate.table([{"src_ip": "1.2.3.4", "count": "7"}, {"src_ip": "5.6.7.8", "count": "10"}])
    assert text.splitlines()[0].split() == ["src_ip", "count"] and "1.2.3.4" in text
    assert investigate.table([]) == "(no results)"


def test_searches_use_the_log_names_that_nifi_writes():
    from pathlib import Path

    import prepare_bots
    views = Path(deploy_flow.ROOT / "splunk/seclog_app/default/data/ui/views").glob("*.xml")
    for text in [*investigate.SEARCHES.values(), *(v.read_text() for v in views)]:
        for name in re.findall(r'source_type="([^"]+)"', text):
            assert name in prepare_bots.SOURCES, name
