import sqlite3
from pathlib import Path

# Saves to TeamA/team_a.db, totally separate from Team B
DB_FILE = Path(__file__).parent / "team_a.db"


def get_connection():
    return sqlite3.connect(DB_FILE)


def initialize_team_a_database():
    connection = get_connection()
    cursor = connection.cursor()

    # 1. Agents Table (Team A managed)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            name TEXT,
            description TEXT,
            status TEXT,
            created_at TEXT
        )
    """)

    # 2. Permissions Table (Direct Agent Permissions)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id TEXT NOT NULL,
            resource TEXT NOT NULL,
            action TEXT NOT NULL,
            FOREIGN KEY (agent_id) REFERENCES agents (agent_id)
        )
    """)

    # 3. Delegations Table (Human-to-Agent Delegations)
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
    initialize_team_a_database()
    print("Team A database initialized at team_a.db successfully.")
