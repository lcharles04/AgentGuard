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
            agent_id TEXT,
            tool TEXT,
            action TEXT,
            resource TEXT,
            decision TEXT,
            reason TEXT,
            result TEXT,
            timestamp TEXT
        )
    """)

    connection.commit()
    connection.close()


if __name__ == "__main__":
    initialize_database()
    print("Database initialized successfully.")