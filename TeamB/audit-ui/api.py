import os
import secrets
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

app = FastAPI(title="AgentGuard Audit API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

DB_FILE = (
    Path(__file__).resolve().parent.parent
    / "database"
    / "agentguard.db"
)

# Set these environment variables before starting the API.
DEMO_USERNAME = os.environ.get("AGENTGUARD_USERNAME", "admin")
DEMO_PASSWORD = os.environ.get("AGENTGUARD_PASSWORD")

# In-memory demo sessions. Restarting the API logs everyone out.
SESSIONS = {}
SESSION_DURATION = timedelta(hours=1)
bearer_scheme = HTTPBearer(auto_error=False)


class LoginRequest(BaseModel):
    username: str
    password: str


def require_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Please log in.")

    token = credentials.credentials
    expiry = SESSIONS.get(token)

    if expiry is None:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")

    if datetime.now(timezone.utc) >= expiry:
        SESSIONS.pop(token, None)
        raise HTTPException(status_code=401, detail="Session expired. Please log in.")

    return True


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/login")
def login(request: LoginRequest):
    if not DEMO_PASSWORD:
        raise HTTPException(
            status_code=503,
            detail="Login is not configured. Set AGENTGUARD_PASSWORD before starting the API.",
        )

    valid_username = secrets.compare_digest(request.username, DEMO_USERNAME)
    valid_password = secrets.compare_digest(request.password, DEMO_PASSWORD)

    if not (valid_username and valid_password):
        raise HTTPException(status_code=401, detail="Incorrect username or password.")

    token = secrets.token_urlsafe(32)
    SESSIONS[token] = datetime.now(timezone.utc) + SESSION_DURATION

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": int(SESSION_DURATION.total_seconds()),
    }


@app.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if credentials:
        SESSIONS.pop(credentials.credentials, None)
    return {"status": "logged out"}


@app.get("/audit-records")
def get_audit_records(_: bool = Depends(require_session)):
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
