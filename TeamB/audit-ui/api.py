
from pathlib import Path
import sqlite3

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="AgentGuard Audit API")

# Allow the React development server to access this API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)

# Use the existing Team B SQLite database.
DB_FILE = (
    Path(__file__).resolve().parent.parent
    / "database"
    / "agentguard.db"
)


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/audit-records")
def get_audit_records():
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.execute(
            """
            SELECT
                id,
                request_id,
                agent_id,
                delegator,
                action,
                resource,
                risk,
                decision,
                reason,
                approval,
                result,
                timestamp,
                authorization_timestamp,
                execution_timestamp
            FROM audit_records
            ORDER BY id DESC
            """
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()