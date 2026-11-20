
import os
import sys
import secrets
import sqlite3
import uuid

from pathlib import Path
from datetime import datetime, timedelta, timezone

import pyotp
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel


# =========================================================
# PATHS AND ENVIRONMENT
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parents[1]
RUNTIME_DIR = ROOT_DIR / "TeamB" / "runtime"
AUDIT_DIR = ROOT_DIR / "TeamB" / "audit"

load_dotenv(BASE_DIR / ".env")
load_dotenv(ROOT_DIR / ".env", override=False)

for directory in (RUNTIME_DIR, AUDIT_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))


# Existing Gemini and Team A implementations
from gemini_agent import generate_gemini_request
from team_a_client import TeamAApi, TeamAError, DEFAULT_APPROVER_ID
import audit_log
import db as audit_db

# Make sure audit_records has every column (including policy_engine)
# before anything writes to it.
audit_db.initialize_database()


# =========================================================
# APPLICATION
# =========================================================

app = FastAPI(title="AgentGuard Audit API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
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


# =========================================================
# TEAM A CONNECTION
# =========================================================

TEAM_A_URL = "http://127.0.0.1:8000"

team_a = TeamAApi(TEAM_A_URL)


# These are the existing registered agents.
# We do not register new agents from the Runtime UI.

RUNTIME_AGENTS = {
    "ResearchAgent": "agent-94867970",
    "EmailAgent": "agent-280fc6c2",
    "RecordsAgent": "agent-d6456cfa",
}


# =========================================================
# REQUEST MODELS
# =========================================================

class LoginRequest(BaseModel):
    username: str
    password: str


class MFARequest(BaseModel):
    challenge_token: str
    code: str


class RuntimeGenerateRequest(BaseModel):
    agent_name: str


# =========================================================
# AUTHENTICATION
# =========================================================

def require_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Please log in.")

    token = credentials.credentials
    expiry = SESSIONS.get(token)

    if expiry is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session.",
        )

    if datetime.now(timezone.utc) >= expiry:
        SESSIONS.pop(token, None)
        raise HTTPException(
            status_code=401,
            detail="Session expired. Please log in.",
        )

    return True


def create_session():
    token = secrets.token_urlsafe(32)

    SESSIONS[token] = (
        datetime.now(timezone.utc) + SESSION_DURATION
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": int(SESSION_DURATION.total_seconds()),
    }


# =========================================================
# RUNTIME DATABASE
# =========================================================

def initialize_runtime_database():
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_FILE)

    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS runtime_requests (
                request_id TEXT PRIMARY KEY,
                approval_id TEXT,
                agent_id TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                resource TEXT NOT NULL,
                action TEXT NOT NULL,
                risk TEXT,
                decision TEXT NOT NULL,
                reason TEXT,
                status TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                approver_id TEXT,
                decided_at TEXT,
                policy_engine TEXT,
                guardrails TEXT
            )
            """
        )

        existing = {
            row[1]
            for row in connection.execute("PRAGMA table_info(runtime_requests)")
        }

        for column in ("policy_engine", "guardrails"):
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE runtime_requests ADD COLUMN {column} TEXT"
                )

        connection.commit()

    finally:
        connection.close()


initialize_runtime_database()


def save_runtime_request(
    request_id,
    approval_id,
    agent_id,
    agent_name,
    resource,
    action,
    risk,
    decision,
    reason,
    status,
    policy_engine="N/A",
    guardrails="",
):
    connection = sqlite3.connect(DB_FILE)

    try:
        connection.execute(
            """
            INSERT INTO runtime_requests (
                request_id,
                approval_id,
                agent_id,
                agent_name,
                resource,
                action,
                risk,
                decision,
                reason,
                status,
                requested_at,
                policy_engine,
                guardrails
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request_id,
                approval_id,
                agent_id,
                agent_name,
                resource,
                action,
                risk,
                decision,
                reason,
                status,
                datetime.now().isoformat(),
                policy_engine,
                guardrails,
            ),
        )

        connection.commit()

    finally:
        connection.close()


def update_runtime_approval(
    approval_id,
    status,
    approver_id,
):
    connection = sqlite3.connect(DB_FILE)

    try:
        connection.execute(
            """
            UPDATE runtime_requests
            SET status = ?,
                approver_id = ?,
                decided_at = ?
            WHERE approval_id = ?
            """,
            (
                status,
                approver_id,
                datetime.now().isoformat(),
                approval_id,
            ),
        )

        connection.commit()

        cursor = connection.execute(
            """
            SELECT request_id
            FROM runtime_requests
            WHERE approval_id = ?
            """,
            (approval_id,),
        )

        row = cursor.fetchone()

        return row[0] if row else None

    finally:
        connection.close()


def update_audit_record(
    request_id,
    approval_text,
    result_text,
    reason,
):
    if not request_id:
        return

    connection = sqlite3.connect(DB_FILE)

    try:
        connection.execute(
            """
            UPDATE audit_records
            SET approval = ?,
                result = ?,
                reason = ?
            WHERE request_id = ?
            """,
            (
                approval_text,
                result_text,
                reason,
                request_id,
            ),
        )

        connection.commit()

    finally:
        connection.close()
def record_human_approval_decision(approval_id, decision):
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    try:
        row = connection.execute(
            """
            SELECT request_id, agent_id, resource, action, risk, reason,
                   policy_engine
            FROM runtime_requests
            WHERE approval_id = ?
            """,
            (approval_id,),
        ).fetchone()

        if not row:
            return

        approved = decision == "ALLOW"

        audit_log.log_action(
            row["agent_id"],
            request_id=row["request_id"],
            action=f'{row["resource"]}:{row["action"]}',
            resource=row["resource"],
            risk=row["risk"] or "UNKNOWN",
            decision=decision,
            reason=(
                "Human approval granted."
                if approved
                else "Human approval denied."
            ),
            approval=f"human {decision.lower()} ({approval_id})",
            result=(
                "approved by human"
                if approved
                else "blocked: human denied approval"
            ),
            authorization_timestamp=datetime.now().isoformat(),
            policy_engine="human",
        )

    finally:
        connection.close()

# =========================================================
# AUDIT LOGGING
# =========================================================

def record_runtime_decision(
    agent_id,
    request_id,
    resource,
    action,
    risk,
    decision,
    reason,
    approval_id,
    policy_engine="N/A",
):
    result_text = {
        "ALLOW": "authorized, not yet executed",
        "DENY": "blocked",
        "REQUIRE_APPROVAL": "waiting for human approval",
    }.get(decision, "blocked")

    audit_log.log_action(
        agent_id,
        request_id=request_id,
        action=f"{resource}:{action}",
        resource=resource,
        approval=approval_id or "N/A",
        result=result_text,
        delegator="N/A",
        risk=risk,
        decision=decision,
        reason=reason,
        authorization_timestamp=datetime.now().isoformat(),
        policy_engine=policy_engine,
    )


# =========================================================
# EXISTING LOGIN AND MFA ENDPOINTS
# =========================================================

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


# =========================================================
# EXISTING AUDIT DASHBOARD ENDPOINT
# =========================================================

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
                execution_timestamp,
                policy_engine
            FROM audit_records
            ORDER BY id DESC
            """
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()


# =========================================================
# RUNTIME: GENERATE AND AUTHORIZE REQUEST
# =========================================================

@app.post("/runtime/generate")
def runtime_generate(
    request: RuntimeGenerateRequest,
    _: bool = Depends(require_session),
):
    agent_name = request.agent_name

    if agent_name not in RUNTIME_AGENTS:
        raise HTTPException(
            status_code=400,
            detail="Unknown agent.",
        )

    agent_id = RUNTIME_AGENTS[agent_name]

    try:
        # Use your existing Gemini function.
        generated = generate_gemini_request(
            agent_name,
            agent_id,
        )

        resource = generated["resource"]
        action = generated["action"]
        context = generated.get("context", {})

        # Create one ID for both Runtime and Audit Dashboard.
        request_id = f"REQ-{uuid.uuid4().hex[:8]}"

        # Send the generated request to Team A.
        # Team A makes the actual authorization decision.
        result = team_a.authorize(
            agent_id,
            resource,
            action,
            context,
        )

        decision = result.get("decision", "DENY")
        reason = result.get("reason", "")
        risk = result.get("risk_level", "UNKNOWN")
        approval_id = result.get("approval_id")
        policy_engine = result.get("policy_engine") or "python-check"
        guardrails = result.get("guardrails") or []

        if not isinstance(guardrails, list):
            guardrails = []

        guardrails = [str(note)[:200] for note in guardrails[:5]]

        if decision not in ("ALLOW", "DENY", "REQUIRE_APPROVAL"):
            decision = "DENY"
            reason = "Unexpected authorization response from Team A."

        if decision == "REQUIRE_APPROVAL" and not approval_id:
            decision = "DENY"
            reason = "Team A returned REQUIRE_APPROVAL without an approval ID."

        status = {
            "ALLOW": "authorized",
            "DENY": "denied",
            "REQUIRE_APPROVAL": "pending",
        }[decision]

        # Save the request and approval ID relationship.
        save_runtime_request(
            request_id=request_id,
            approval_id=approval_id,
            agent_id=agent_id,
            agent_name=agent_name,
            resource=resource,
            action=action,
            risk=risk,
            decision=decision,
            reason=reason,
            status=status,
            policy_engine=policy_engine,
            guardrails="; ".join(guardrails),
        )

        # Write the same request ID into the official audit database.
        record_runtime_decision(
            agent_id=agent_id,
            request_id=request_id,
            resource=resource,
            action=action,
            risk=risk,
            decision=decision,
            reason=reason,
            approval_id=approval_id,
            policy_engine=policy_engine,
        )

        return {
            "request_id": request_id,
            "approval_id": approval_id,
            "agent_id": agent_id,
            "agent_name": agent_name,
            "resource": resource,
            "action": action,
            "context": context,
            "generated_by": generated.get("generated_by", "Gemini"),
            "decision": decision,
            "risk": risk,
            "reason": reason,
            "status": status,
            "policy_engine": policy_engine,
            "ai_decision": result.get("ai_decision"),
            "ai_risk_level": result.get("ai_risk_level"),
            "guardrails": guardrails,
        }

    except TeamAError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error),
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Runtime request failed: {error}",
        )


# =========================================================
# RUNTIME: LOAD PENDING APPROVALS
# =========================================================

@app.get("/runtime/approvals/pending")
def runtime_pending_approvals(
    _: bool = Depends(require_session),
):
    try:
        pending = team_a._send(
            "GET",
            "/approvals/pending",
        )

        connection = sqlite3.connect(DB_FILE)
        connection.row_factory = sqlite3.Row

        try:
            for item in pending:
                approval_id = item.get("approval_id")

                if not approval_id:
                    continue

                cursor = connection.execute(
                    """
                    SELECT request_id, agent_name, reason, policy_engine,
                           guardrails
                    FROM runtime_requests
                    WHERE approval_id = ?
                    """,
                    (approval_id,),
                )

                row = cursor.fetchone()

                item["request_id"] = (
                    row["request_id"] if row else None
                )

                if row:
                    item["agent_name"] = row["agent_name"]
                    item["reason"] = row["reason"]
                    item["policy_engine"] = row["policy_engine"]
                    item["guardrails"] = row["guardrails"]

        finally:
            connection.close()

        return pending

    except TeamAError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error),
        )


# =========================================================
# RUNTIME: APPROVE REQUEST
# =========================================================

@app.post("/runtime/approvals/{approval_id}/approve")
def runtime_approve(
    approval_id: str,
    _: bool = Depends(require_session),
):
    admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not admin_secret:
        raise HTTPException(
            status_code=503,
            detail="Administrator credentials are not configured.",
        )

    try:
        result = team_a.approve(
            approval_id,
            admin_secret,
            DEFAULT_APPROVER_ID,
        )

        if result.get("status") != "approved":
            raise HTTPException(
                status_code=400,
                detail=result,
            )

        request_id = update_runtime_approval(
            approval_id,
            "approved",
            DEFAULT_APPROVER_ID,
        )

        update_audit_record(
            request_id,
            f"approved by human ({approval_id})",
            "approved by human; not yet executed",
            "Human approval granted.",
        )
        record_human_approval_decision(approval_id, "ALLOW")

        return {
            "status": "approved",
            "approval_id": approval_id,
            "request_id": request_id,
            "credential_id": result.get("credential_id"),
            "expires_at": result.get("expires_at"),
        }

    except TeamAError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error),
        )


# =========================================================
# RUNTIME: DENY REQUEST
# =========================================================

@app.post("/runtime/approvals/{approval_id}/deny")
def runtime_deny(
    approval_id: str,
    _: bool = Depends(require_session),
):
    admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not admin_secret:
        raise HTTPException(
            status_code=503,
            detail="Administrator credentials are not configured.",
        )

    try:
        result = team_a.deny(
            approval_id,
            admin_secret,
            DEFAULT_APPROVER_ID,
        )

        if result.get("status") != "denied":
            raise HTTPException(
                status_code=400,
                detail=result,
            )

        request_id = update_runtime_approval(
            approval_id,
            "denied",
            DEFAULT_APPROVER_ID,
        )

        update_audit_record(
            request_id,
            f"denied by human ({approval_id})",
            "blocked: human denied approval",
            "Human approval denied.",
        )
        record_human_approval_decision(approval_id, "DENIED")

        return {
            "status": "denied",
            "approval_id": approval_id,
            "request_id": request_id,
        }

    except TeamAError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error),
        )


# =========================================================
# RUNTIME: APPROVAL HISTORY
# =========================================================

@app.get("/runtime/approvals/history")
def runtime_approval_history(
    _: bool = Depends(require_session),
):
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.execute(
            """
            SELECT
                request_id,
                approval_id,
                agent_id,
                agent_name,
                resource,
                action,
                risk,
                decision,
                reason,
                status,
                requested_at,
                approver_id,
                decided_at,
                policy_engine
            FROM runtime_requests
            WHERE decision = 'REQUIRE_APPROVAL'
            ORDER BY requested_at DESC
            """
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()


# =========================================================
# RUNTIME: RECENT AI POLICY DECISIONS
# =========================================================

@app.get("/runtime/requests")
def runtime_recent_requests(
    _: bool = Depends(require_session),
):
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.execute(
            """
            SELECT
                request_id,
                approval_id,
                agent_id,
                agent_name,
                resource,
                action,
                risk,
                decision,
                reason,
                status,
                requested_at,
                policy_engine,
                guardrails
            FROM runtime_requests
            ORDER BY requested_at DESC
            LIMIT 20
            """
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()
