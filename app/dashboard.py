
import streamlit as st
import sys
from pathlib import Path

# Make the app folder available for imports
APP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = APP_DIR.parent

sys.path.insert(0, str(APP_DIR))

from database import get_connection, save_alert_decision

# Dashboard configuration
st.set_page_config(
    page_title="Microfinance SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Microfinance Lending Platform SOC")
st.caption("Security Alert Triage Dashboard")

# Retrieve alerts from SQLite
def get_alerts():
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC"
        ).fetchall()
        return [dict(row) for row in rows]

alerts = get_alerts()

st.subheader("Alert Overview")

# Display summary metrics
total_alerts = len(alerts)
open_alerts = sum(1 for alert in alerts if alert["status"] == "Open")
high_alerts = sum(1 for alert in alerts if alert["severity"] == "High")

col1, col2, col3 = st.columns(3)

col1.metric("Total Alerts", total_alerts)
col2.metric("Open Alerts", open_alerts)
col3.metric("High Severity", high_alerts)


st.divider()
st.subheader("Security Alerts")

if alerts:
    display_data = [
        {
            "Alert ID": alert["id"][:8],
            "Rule": alert["rule"],
            "Asset": alert["asset"],
            "Owner": alert["owner"],
            "MITRE Technique": alert["technique"],
            "Severity": alert["severity"],
            "Status": alert["status"],
            "Decision": alert["decision"] or "Pending",
            "Timestamp": alert["timestamp"]
        }
        for alert in alerts
    ]

    # Display the table only once
    st.dataframe(
        display_data,
        use_container_width=True,
        hide_index=True
    )

    st.divider()
    st.subheader("Analyst Triage")

    for alert in alerts:
        if alert["status"] == "Open":
            st.write(f"**Alert:** {alert['rule']}")
            st.caption(f"Alert ID: {alert['id']}")

            col1, col2 = st.columns(2)

            with col1:
                if st.button("True Positive", key=f"tp_{alert['id']}"):
                    save_alert_decision(alert["id"], "True Positive")
                    st.success("Alert marked as True Positive.")
                    st.rerun()

            with col2:
                if st.button("False Positive", key=f"fp_{alert['id']}"):
                    save_alert_decision(alert["id"], "False Positive")
                    st.success("Alert marked as False Positive.")
                    st.rerun()

            st.divider()

        else:
            st.write(f"**{alert['rule']}** — {alert['decision']}")
            st.caption(f"Decision recorded: {alert['decision_timestamp']}")

else:
    st.info("No alerts found. Run the pipeline to generate alerts.")
