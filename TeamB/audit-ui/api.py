
import os
import secrets
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pyotp
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = FastAPI(title="AgentGuard Audit API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

DB_FILE = BASE_DIR.parent / "database" / "agentguard.db"

DEMO_USERNAME = os.environ.get("AGENTGUARD_USERNAME", "admin")
DEMO_PASSWORD = os.environ.get("AGENTGUARD_PASSWORD")
TOTP_SECRET = os.environ.get("AGENTGUARD_TOTP_SECRET")

SESSIONS = {}
MFA_CHALLENGES = {}
SESSION_DURATION = timedelta(hours=1)
CHALLENGE_DURATION = timedelta(minutes=5)
bearer_scheme = HTTPBearer(auto_error=False)


class LoginRequest(BaseModel):
    username: str
    password: str


class MFARequest(BaseModel):
    challenge_token: str
    code: str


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


def create_session():
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = datetime.now(timezone.utc) + SESSION_DURATION
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": int(SESSION_DURATION.total_seconds()),
    }


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/login")
def login(request: LoginRequest):
    if not DEMO_PASSWORD or not TOTP_SECRET:
        raise HTTPException(
            status_code=503,
            detail="Login is not configured. Check the dashboard .env file.",
        )

    valid_username = secrets.compare_digest(
        request.username, DEMO_USERNAME
    )
    valid_password = secrets.compare_digest(
        request.password, DEMO_PASSWORD
    )

    if not (valid_username and valid_password):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password.",
        )

    challenge = secrets.token_urlsafe(32)
    MFA_CHALLENGES[challenge] = (
        datetime.now(timezone.utc) + CHALLENGE_DURATION
    )

    return {
        "mfa_required": True,
        "challenge_token": challenge,
        "expires_in": int(CHALLENGE_DURATION.total_seconds()),
    }


@app.post("/verify-mfa")
def verify_mfa(request: MFARequest):
    if not TOTP_SECRET:
        raise HTTPException(
            status_code=503,
            detail="MFA is not configured.",
        )

    expiry = MFA_CHALLENGES.get(request.challenge_token)

    if expiry is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired MFA challenge.",
        )

    if datetime.now(timezone.utc) >= expiry:
        MFA_CHALLENGES.pop(request.challenge_token, None)
        raise HTTPException(
            status_code=401,
            detail="MFA challenge expired. Please log in again.",
        )

    if not request.code.isdigit() or len(request.code) != 6:
        raise HTTPException(
            status_code=401,
            detail="Enter the 6-digit authenticator code.",
        )

    totp = pyotp.TOTP(TOTP_SECRET)

    if not totp.verify(request.code, valid_window=1):
        raise HTTPException(
            status_code=401,
            detail="Incorrect or expired authenticator code.",
        )

    MFA_CHALLENGES.pop(request.challenge_token, None)
    return create_session()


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
