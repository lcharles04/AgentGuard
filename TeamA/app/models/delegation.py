import sqlite3
from pathlib import Path

DB_FILE = Path(__file__).parent / "agentguard.db"


def get_connection():
    return sqlite3.connect(DB_FILE)


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    # Agents Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            name TEXT,
            description TEXT,
            status TEXT,
            created_at TEXT
        )
    """)

    # Direct Agent Permissions Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            resource TEXT NOT NULL,
            action TEXT NOT NULL,
            FOREIGN KEY (agent_id) REFERENCES agents (agent_id)
        )
    """)

    # Human-to-Agent Delegations Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS delegations (
            delegation_id TEXT PRIMARY KEY,
            human_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            resource TEXT NOT NULL,
            action TEXT NOT NULL,
            expires_at TEXT,
            active INTEGER DEFAULT 1,
            created_at TEXT,
            FOREIGN KEY (agent_id) REFERENCES agents (agent_id)
        )
    """)

    connection.commit()
    connection.close()


if __name__ == "__main__":
    initialize_database()
    print("Database initialized successfully at agentguard.db.")
