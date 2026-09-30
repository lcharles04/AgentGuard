import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
import uuid
from fastapi import APIRouter, HTTPException

from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
from TeamA.app.models.risk import classify_risk, RiskLevel
from TeamA.app.models.credential import Credential
from TeamA.app.routes.agents import agents
from TeamA.app.routes.permissions import agent_permissions
from TeamA.app.routes.credentials import active_credentials
from TeamA.app.routes.approvals import create_pending_approval

router = APIRouter(prefix="/authorize", tags=["Authorization"])

DB_PATH = Path(__file__).resolve().parent.parent.parent / "agentguard.db"


def check_delegation(agent_id: str, resource: str, action: str) -> bool:
    """Checks agentguard.db for an active, non-expired human-to-agent delegation."""
    if not DB_PATH.exists():
        return False
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        now_str = datetime.utcnow().isoformat()
        cur.execute(
            """
            SELECT delegation_id FROM delegations
            WHERE agent_id = ? AND resource = ? AND action = ?
              AND active = 1 AND (expires_at IS NULL OR expires_at > ?)
            """,
            (agent_id, resource, action, now_str),
        )
        row = cur.fetchone()
        conn.close()
        return row is not None
    except Exception:
        return False


@router.post("", response_model=AuthorizationResponse)
def authorize(request: AuthorizationRequest):
    # 1. Validate agent exists
    if request.agent_id not in agents:
        raise HTTPException(
            status_code=404, detail=f"Agent '{request.agent_id}' not found"
        )

    # 2. Format requested permission
    permission_value = f"{request.resource}:{request.action}"

    # 3. Classify risk level
    risk_level = classify_risk(request.resource, request.action)

    # 4. Check assigned permissions (Direct OR Delegated HMA)
    assigned_permissions = agent_permissions.get(request.agent_id, [])
    has_direct_permission = permission_value in assigned_permissions
    has_delegated_permission = False

    if not has_direct_permission:
        has_delegated_permission = check_delegation(
            request.agent_id, request.resource, request.action
        )

    is_allowed = has_direct_permission or has_delegated_permission

    # 5. Deny access if neither direct nor delegated permissions exist
    if not is_allowed:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks direct or delegated human permission assignment.",
            risk_level=risk_level.value,
        )

    # 6. High-risk actions require human approval - create a pending approval record
    if risk_level == RiskLevel.HIGH:
        approval_id = create_pending_approval(
            request.agent_id, request.resource, request.action, risk_level.value
        )
        return AuthorizationResponse(
            decision="REQUIRE_APPROVAL",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Agent has authorization, but this action is high-risk and requires human approval.",
            risk_level=risk_level.value,
            approval_id=approval_id,
        )

    # 7. Low / Medium risk actions are allowed - issue a short-lived credential
    reason_msg = (
        "Agent possesses explicit direct permission."
        if has_direct_permission
        else "Agent possesses valid delegated human permission."
    )

    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.now()
    expires = issued_at + timedelta(minutes=15)
    active_credentials[credential_id] = Credential(
        credential_id=credential_id,
        agent_id=request.agent_id,
        resource=request.resource,
        action=request.action,
        issued_at=issued_at.isoformat(),
        expires_at=expires.isoformat(),
    )

    return AuthorizationResponse(
        decision="ALLOW",
        agent_id=request.agent_id,
        permission=permission_value,
        reason=reason_msg,
        risk_level=risk_level.value,
        credential_id=credential_id,
        expires_at=expires.isoformat(),
    )
