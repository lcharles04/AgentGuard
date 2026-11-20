
import sqlite3
from pathlib import Path

DB_FILE = Path(__file__).parent / "agentguard.db"


def get_connection():
    return sqlite3.connect(DB_FILE)


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            name TEXT,
            description TEXT,
            status TEXT,
            created_at TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT,
            resource TEXT,
            action TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT,
            agent_id TEXT,
            delegator TEXT,
            action TEXT,
            resource TEXT,
            risk TEXT,
            decision TEXT,
            reason TEXT,
            approval TEXT,
            result TEXT,
            timestamp TEXT,
            authorization_timestamp TEXT,
            execution_timestamp TEXT,
            policy_engine TEXT
        )
    """)

    # Add any missing columns without deleting existing records.
    cursor.execute("PRAGMA table_info(audit_records)")
    existing_columns = {column[1] for column in cursor.fetchall()}

    new_columns = {
        "request_id": "TEXT",
        "delegator": "TEXT",
        "risk": "TEXT",
        "approval": "TEXT",
        "authorization_timestamp": "TEXT",
        "execution_timestamp": "TEXT",
        "policy_engine": "TEXT"
    }

    for column, data_type in new_columns.items():
        if column not in existing_columns:
            cursor.execute(
                f"ALTER TABLE audit_records ADD COLUMN {column} {data_type}"
            )

    connection.commit()
    connection.close()


if __name__ == "__main__":
    initialize_database()
    print("Database initialized successfully.")