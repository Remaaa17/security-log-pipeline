"""Read-only dashboard. Connection details come from the PG* variables in compose.yaml."""
from datetime import datetime, time, timedelta, timezone

import altair as alt
import pandas as pd
import psycopg
import streamlit as st

TYPES = ["web", "firewall", "login"]
COLORS = ["#257de0", "#f47230", "#00b894"]  # checked for colour-blind readers
RULES = {
    "brute_force": "Brute force",
    "compromised_login": "Compromised login",
    "port_scan": "Port scan",
    "impossible_travel": "Impossible travel",
}

st.set_page_config(page_title="Security logs", page_icon="🛡️", layout="wide")


def query(sql: str, params: tuple = ()) -> pd.DataFrame:
    cursor = conn.execute(sql, params)
    return pd.DataFrame(cursor.fetchall(), columns=[c.name for c in cursor.description])


def show() -> None:
    st.title("Security logs")
    days = query("SELECT DISTINCT (hour AT TIME ZONE 'UTC')::date AS day FROM hourly_summary ORDER BY day DESC")
    if days.empty:
        st.info("No data yet. Run `python -m pipeline run`, then refresh this page.")
        return
    day = st.selectbox("Day (all times are UTC)", days["day"].tolist(), width=240)
    start = datetime.combine(day, time(), timezone.utc)
    period = (start, start + timedelta(days=1))

    hourly = query("SELECT hour, event_type, events, failed_logins FROM hourly_summary "
                   "WHERE hour >= %s AND hour < %s ORDER BY hour", period)
    alerts = query("SELECT severity, first_seen, last_seen, rule, entity, details FROM alerts "
                   "WHERE first_seen >= %s AND first_seen < %s "
                   "ORDER BY severity = 'high' DESC, first_seen", period)
    rejected = query("SELECT reason, count(*) AS records FROM rejected_logs GROUP BY reason ORDER BY records DESC")
    alerts["rule"] = alerts["rule"].map(RULES)

    boxes = st.columns(4)
    boxes[0].metric("Events", f"{hourly['events'].sum():,}")
    boxes[1].metric("Failed logins", f"{hourly['failed_logins'].sum():,}")
    boxes[2].metric("Alerts", len(alerts), help=f"{(alerts['severity'] == 'high').sum()} are high severity")
    boxes[3].metric("Rejected records, all days", f"{rejected['records'].sum():,}")

    left, right = st.columns([2, 1])
    with left:
        st.subheader("Events per hour")
        hourly["hour_label"] = hourly["hour"].dt.strftime("%H:00")
        st.altair_chart(
            alt.Chart(hourly).mark_bar(stroke="white", strokeWidth=1).encode(
                x=alt.X("hour_label:O", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=True),
                        scale=alt.Scale(domain=[f"{h:02}:00" for h in range(24)])),
                y=alt.Y("events:Q", title=None, axis=alt.Axis(format=",d", tickCount=5)),
                color=alt.Color("event_type:N", title=None, scale=alt.Scale(domain=TYPES, range=COLORS),
                                legend=alt.Legend(orient="top")),
                tooltip=[alt.Tooltip("hour_label", title="Hour"), alt.Tooltip("event_type", title="Type"),
                         alt.Tooltip("events", title="Events", format=",d")],
            ).properties(height=300))
    with right:
        st.subheader("Alerts by type")
        by_rule = alerts["rule"].value_counts().reindex(RULES.values(), fill_value=0)
        by_rule = by_rule.rename_axis("rule").reset_index(name="alerts")
        bars = alt.Chart(by_rule).encode(
            x=alt.X("alerts:Q", title=None, axis=None),
            y=alt.Y("rule:N", title=None, sort=None, axis=alt.Axis(labelLimit=200, ticks=False, domain=False)),
            tooltip=[alt.Tooltip("rule", title="Type"), alt.Tooltip("alerts", title="Alerts")])
        st.altair_chart((bars.mark_bar(color=COLORS[0], size=22, cornerRadiusEnd=4)
                         + bars.mark_text(align="left", dx=6).encode(text="alerts:Q")).properties(height=300))

    st.subheader("Alerts")
    if alerts.empty:
        st.success("No alerts on this day.")
    else:
        alerts["severity"] = alerts["severity"].map({"high": "🔴 High", "medium": "🟠 Medium"})
        clock = st.column_config.DatetimeColumn(format="MMM D, HH:mm:ss", timezone="UTC")
        st.dataframe(alerts, hide_index=True, column_config={
            "severity": "Severity", "rule": "Type", "entity": "IP address or user", "details": "What happened",
            "first_seen": clock | {"label": "First seen"}, "last_seen": clock | {"label": "Last seen"}})

    left, right = st.columns(2)
    with left:
        st.subheader("Rejected records, all days")
        st.dataframe(rejected, hide_index=True, column_config={"reason": "Reason", "records": "Records"})
    scores = query("SELECT rule, attacks, caught, missed, false_alarms FROM scorecard ORDER BY rule")
    if not scores.empty:
        with right:
            st.subheader("Detection scorecard, all days")
            scores["rule"] = scores["rule"].map(RULES)
            st.dataframe(scores, hide_index=True, column_config={
                "rule": "Type", "attacks": "Hidden", "caught": "Caught", "missed": "Missed",
                "false_alarms": "False alarms"})
            st.caption("Compares the alerts with the attacks hidden in the sample logs.")


try:
    with psycopg.connect(connect_timeout=5) as conn:
        show()
except psycopg.errors.UndefinedTable:
    st.info("No data yet. Run `python -m pipeline run`, then refresh this page.")
except psycopg.OperationalError:
    st.error("The database is not reachable. Run `python scripts/setup_project.py`, then refresh this page.")
