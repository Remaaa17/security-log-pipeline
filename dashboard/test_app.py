"""Run inside the container, after `python -m pipeline run`:
docker compose exec dashboard python test_app.py"""
import os

from streamlit.testing.v1 import AppTest


def page(database: str) -> AppTest:
    os.environ["PGDATABASE"] = database
    return AppTest.from_file("app.py", default_timeout=30).run()


empty = page("postgres")  # a database without our tables
assert not empty.exception
assert "No data yet" in empty.info[0].value

missing = page("does_not_exist")
assert not missing.exception
assert "not reachable" in missing.error[0].value

full = page("security_logs")
assert not full.exception, full.exception
assert [m.label for m in full.metric][:3] == ["Events", "Failed logins", "Alerts"]
assert len(full.dataframe) == 3
print("dashboard tests passed")
