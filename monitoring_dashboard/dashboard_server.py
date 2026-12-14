"""Local, read-only monitoring view. No third-party IP lookups."""

import json
import sqlite3
import time
from datetime import UTC, datetime

import altair as alt
import pandas as pd
import streamlit as st

from security_gateway.quarantine_manager import QUARANTINE_TIME
from storage import BLOCKING_EVENTS, ROOT, dashboard_snapshot, readings

st.set_page_config(page_title="Gateway overview · IoT security", layout="wide")
st.markdown(
    """
<style>
.block-container {padding-top: 4rem; max-width: 1280px}
[data-testid="stMetric"] {background: white; border: 1px solid #d7e2dd; border-radius: 12px;
    padding: 1rem 1.25rem;}
[data-testid="stMetricValue"] {font-weight: 650; font-variant-numeric: tabular-nums}
h1 {letter-spacing: -0.045em}
</style>
""",
    unsafe_allow_html=True,
)
st.caption("IOT SECURITY   /   LOCAL MONITOR")
left, right = st.columns([5, 1], vertical_alignment="center")
left.title("Gateway overview")
right.button("Refresh", icon=":material/refresh:")  # Each click reruns the whole page.
st.caption(f"Snapshot at {datetime.now(UTC):%H:%M:%S} UTC · Counters cover all stored events.")

try:
    counts, events, addresses, quarantine, devices = dashboard_snapshot(
        time.time() - QUARANTINE_TIME
    )
    traffic = readings(limit=500)
except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
    st.error(
        "Could not read local state. Check database permissions and the format of older JSON files."
    )
    st.stop()

metrics = st.columns(4)
metrics[0].metric("Security events", sum(counts.values()))
metrics[1].metric("Blocked requests", sum(counts.get(e, 0) for e in BLOCKING_EVENTS))
metrics[2].metric("Flagged addresses", len(addresses))
metrics[3].metric("In quarantine", len(quarantine))

sensors, activity, controls, audit = st.tabs(
    ["Telemetry", "Security events", "Access controls", "Local audit"]
)
with sensors:
    st.subheader("Sensor history")
    if not traffic:
        st.info(
            "Waiting for the first accepted reading. Send a sample to the gateway on port 9000."
        )
    else:
        df = pd.DataFrame([{**row["data"], "timestamp": row["timestamp"]} for row in traffic])
        st.caption("Readings in arrival order · Most recent 500 accepted messages")
        choices = sorted(
            set(df.columns) - {"device_id", "timestamp"}, key=lambda k: (k != "temperature", k)
        )
        field = st.selectbox("Sensor", choices, format_func=str.title)
        data = df[[field, "device_id", "timestamp"]].dropna().reset_index(names="Reading")
        low, high = data[field].min(), data[field].max()
        padding = max((high - low) * 0.1, 0.5)
        chart = (
            alt.Chart(data)
            .mark_line(point=True)
            .encode(
                x=alt.X("Reading:Q", axis=alt.Axis(tickMinStep=1)),
                y=alt.Y(
                    field + ":Q",
                    scale=alt.Scale(domain=[low - padding, high + padding]),
                    title=field.title(),
                ),
                color=alt.Color(
                    "device_id:N",
                    title="Device",
                    scale=alt.Scale(range=["#087568", "#d05a28", "#385abb", "#9353a4"]),
                ),
                tooltip=["device_id", "timestamp", field],
            )
        )
        st.altair_chart(chart, width="stretch")
        st.subheader("Latest messages")
        st.dataframe(df.tail(20).iloc[::-1], hide_index=True, width="stretch")

with activity:
    st.subheader("Recent events")
    if events:
        st.dataframe(events, hide_index=True, width="stretch")
        a, b = st.columns(2)
        a.subheader("By event type")
        a.bar_chart(pd.Series(counts, name="Events"), horizontal=True)
        if devices:
            b.subheader("Most frequently flagged devices")
            b.bar_chart(pd.DataFrame(devices), x="device", y="events", horizontal=True)
    else:
        st.info("No security events recorded.")

with controls:
    a, b = st.columns(2)
    a.subheader("Address decisions")
    if addresses:
        a.dataframe(
            [
                {"IP address": row["ip"], "Decision": "Blocked" if row["blocked"] else "Flagged"}
                for row in addresses
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        a.caption("No addresses flagged.")
    b.subheader("Active quarantine")
    if quarantine:
        b.dataframe(
            [
                {
                    "Device": row["device"],
                    "Expires (UTC)": datetime.fromtimestamp(
                        row["since"] + QUARANTINE_TIME, UTC
                    ).strftime("%H:%M:%S"),
                }
                for row in quarantine
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        b.caption("All quarantine periods have ended." if events else "No devices in quarantine.")

with audit:
    st.subheader("Last saved assessment")
    try:
        report = json.loads(
            (ROOT / "database/vulnerability_report.json").read_text(encoding="utf-8")
        )
        # Older details could contain raw device keys. Show summary fields only.
        summary = [
            {"Severity": item["severity"].upper(), "Finding": item["title"]}
            for item in report["findings"]
        ]
        st.caption(f"{report['scanned_at']} · {len(summary)} findings")
        if summary:
            st.dataframe(summary, hide_index=True, width="stretch")
    except FileNotFoundError:
        st.caption("No saved assessment available.")
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        st.warning("Could not read the saved assessment.")
