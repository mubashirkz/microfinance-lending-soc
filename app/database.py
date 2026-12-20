import sqlite3
from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATABASE_PATH = PROJECT_ROOT / "alerts.db"

def get_connection():
    """Create a connection to the SQLite database."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection

def initialize_database():
    """Create the alerts table if it does not exist."""
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                rule TEXT NOT NULL,
                asset TEXT NOT NULL,
                owner TEXT NOT NULL,
                technique TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                decision TEXT,
                timestamp TEXT NOT NULL,
                decision_timestamp TEXT,
                event_details TEXT NOT NULL
            )
        """)
        columns = [
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(alerts)"
            )
        ]

        if "owner" not in columns:
            connection.execute(
                "ALTER TABLE alerts ADD COLUMN owner TEXT"
            )

def save_alert_decision(alert_id, decision):
    """Save an analyst's decision and the time it was recorded."""
    from datetime import datetime, timezone

    allowed_decisions = ["True Positive", "False Positive"]

    if decision not in allowed_decisions:
        raise ValueError("Invalid analyst decision.")

    decision_time = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE alerts
            SET decision = ?,
                status = 'Closed',
                decision_timestamp = ?
            WHERE id = ?
            """,
            (decision, decision_time, alert_id)
        )

        return cursor.rowcount > 0

if __name__ == "__main__":
    initialize_database()
    print("SQLite database initialized successfully.")
