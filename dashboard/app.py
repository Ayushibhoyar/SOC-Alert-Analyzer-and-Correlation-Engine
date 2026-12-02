
import streamlit as st
import plotly.graph_objects as go
import sys
from pathlib import Path
from collections import Counter

# Add project root to Python path
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from analyzer.log_parser import load_logs
from analyzer.alert_detector import detect_alerts
from analyzer.correlation_engine import correlate_alerts


# Page configuration
st.set_page_config(
    page_title="SOC Alert Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC Alert Analyzer")
st.caption("Security Monitoring and Incident Correlation Dashboard")

# Load sample security logs
LOG_FILE = ROOT_DIR / "data" / "security_logs.csv"

logs = load_logs(str(LOG_FILE))

if logs is None:
    st.error("Unable to load security logs. Check the CSV file.")
    st.stop()

alerts = detect_alerts(logs)
incidents = correlate_alerts(logs, alerts)

# Summary metrics
st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", len(logs))
col2.metric("Total Alerts", len(alerts))
col3.metric("Total Incidents", len(incidents))

critical_count = sum(
    1 for incident in incidents
    if incident["severity"] == "Critical"
)

col4.metric("Critical Incidents", critical_count)

st.divider()

# Alerts section
st.subheader("🚨 Detected Security Alerts")

if alerts:
    for alert in alerts:
        with st.expander(
            f"{alert['alert_type']} | {alert['severity']}"
        ):
            st.write("Source IP:", alert["source_ip"])
            st.write("Username:", alert["username"])
            st.write("Host:", alert["host"])
            st.write("MITRE Technique:", alert["mitre_technique"])
            st.write("Description:", alert["description"])
            st.write("Timestamp:", str(alert["timestamp"]))
else:
    st.success("No alerts detected.")

st.divider()

# Incident investigation section
st.subheader("🔍 Incident Investigation")

if incidents:
    for incident in incidents:
        st.markdown(f"### {incident['incident_id']}")

        st.write("Source IP:", incident["source_ip"])
        st.write("Username:", incident["username"])
        st.write("Host:", incident["host"])
        st.write("Risk Score:", f"{incident['risk_score']}/100")
        st.write("Severity:", incident["severity"])
        st.write("Status:", incident["status"])

        st.write("Evidence:")

        for evidence in incident["evidence"]:
            st.write("- ", evidence)
else:
    st.info("No correlated incidents found.")

st.divider()

# Event distribution
st.subheader("📊 Security Event Distribution")

event_counts = Counter(
    event["event_type"] for event in logs
)

# Create event distribution chart without Pandas
fig = go.Figure(
    data=[
        go.Bar(
            x=list(event_counts.keys()),
            y=list(event_counts.values()),
            text=list(event_counts.values()),
            textposition="auto"
        )
    ]
)

fig.update_layout(
    title="Security Events by Type",
    xaxis_title="Event Type",
    yaxis_title="Number of Events",
    template="plotly_white"
)

st.plotly_chart(fig, use_container_width=True)

# Raw logs
st.subheader("📁 Security Event Logs")

st.dataframe(
    [
        {
            **event,
            "timestamp": str(event["timestamp"])
        }
        for event in logs
    ],
    use_container_width=True
)

# Download alerts
if alerts:
    import csv
    import io

    output = io.StringIO()

    fieldnames = list(alerts[0].keys())
    writer = csv.DictWriter(output, fieldnames=fieldnames)

    writer.writeheader()

    for alert in alerts:
        row = alert.copy()
        row["timestamp"] = str(row["timestamp"])
        writer.writerow(row)

    st.download_button(
        label="Download Security Alerts CSV",
        data=output.getvalue(),
        file_name="soc_alerts.csv",
        mime="text/csv"
    )

st.caption("SOC Alert Analyzer | Educational Security Monitoring Project")
