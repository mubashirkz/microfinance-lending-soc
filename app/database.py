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


if __name__ == "__main__":
    initialize_database()
    print("SQLite database initialized successfully.")
