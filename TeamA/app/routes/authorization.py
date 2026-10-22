
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv

load_dotenv()
RUNTIME_SECRET = os.getenv("AGENTGUARD_RUNTIME_SECRET")
TRUSTED_AGENT_ID = os.getenv("AGENTGUARD_TRUSTED_AGENT_ID")

import uuid

import secrets
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
from TeamA.app.models.risk import classify_risk, RiskLevel

from TeamA.app.models.database_models import (
    AgentDB,
    PermissionDB,
    ResourceDB,
    CredentialDB,
    DelegationDB,
)
from TeamA.app.routes.approvals import create_pending_approval


router = APIRouter(prefix="/authorize", tags=["Authorization"])

def check_delegation(
    agent_id: str,
    resource: str,
    action: str,
    db: Session
) -> bool:
    """Check for an active, non-expired human-to-agent delegation."""

    delegation = db.query(DelegationDB).filter(
        DelegationDB.agent_id == agent_id,
        DelegationDB.resource == resource,
        DelegationDB.action == action,
        DelegationDB.active == 1,
    ).first()

    if not delegation:
        return False

    if delegation.expires_at:
        try:
            expires_at = datetime.fromisoformat(delegation.expires_at)

            if datetime.now() > expires_at:
                return False
        except ValueError:
            return False

    return True


@router.post("", response_model=AuthorizationResponse)
def authorize(
    request: AuthorizationRequest,
    x_runtime_secret: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    # Verify that the request comes from the trusted runtime.
    if (
        not RUNTIME_SECRET
        or not x_runtime_secret
        or not secrets.compare_digest(x_runtime_secret, RUNTIME_SECRET)
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized runtime: invalid or missing authentication."
        )

        # Verify that the authenticated runtime represents this agent.
    if not TRUSTED_AGENT_ID:
        raise HTTPException(
            status_code=503,
            detail="Trusted agent identity is not configured."
        )

    if not secrets.compare_digest(request.agent_id, TRUSTED_AGENT_ID):
        raise HTTPException(
            status_code=403,
            detail="Access denied: Agent identity mismatch."
        )    

    # 1. Validate agent exists in database
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == request.agent_id
    ).first()

    if not agent:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=f"{request.resource}:{request.action}",
            reason="Access denied: Agent identity does not exist.",
            risk_level="UNKNOWN",
        )

    # 2. Validate resource exists
    resource = db.query(ResourceDB).filter(
        ResourceDB.name == request.resource,
        ResourceDB.status == "active"
    ).first()

    if not resource:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=f"{request.resource}:{request.action}",
            reason="Access denied: Requested resource does not exist.",
            risk_level="UNKNOWN",
        )

    permission_value = f"{request.resource}:{request.action}"

    # 3. Classify risk
    risk_level = classify_risk(
        request.resource,
        request.action
    )

    # 4. Check direct database permission
    direct_permission = db.query(PermissionDB).filter(
        PermissionDB.agent_id == request.agent_id,
        PermissionDB.resource == request.resource,
        PermissionDB.action == request.action
    ).first()

    has_direct_permission = direct_permission is not None

    # 5. Check delegated permission if direct permission is absent
    has_delegated_permission = False

    if not has_direct_permission:
        has_delegated_permission = check_delegation(
            request.agent_id,
            request.resource,
            request.action,
            db
        )

    if not has_direct_permission and not has_delegated_permission:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks direct or delegated human permission assignment.",
            risk_level=risk_level.value,
        )

    # 6. High-risk actions require human approval
    if risk_level == RiskLevel.HIGH:
        approval_id = create_pending_approval(
            request.agent_id,
            request.resource,
            request.action,
            risk_level.value
        )

        return AuthorizationResponse(
            decision="REQUIRE_APPROVAL",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Agent has authorization, but this action is high-risk and requires human approval.",
            risk_level=risk_level.value,
            approval_id=approval_id,
        )
    # 7. Low/medium-risk authorized actions receive temporary credentials
    reason_msg = (
        "Agent possesses explicit direct permission."
        if has_direct_permission
        else "Agent possesses valid delegated human permission."
    )

    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.now()
    expires = issued_at + timedelta(minutes=15)

    db_credential = CredentialDB(
        credential_id=credential_id,
        agent_id=request.agent_id,
        resource=request.resource,
        action=request.action,
        issued_at=issued_at.isoformat(),
        expires_at=expires.isoformat(),
        revoked=0,
    )

    db.add(db_credential)
    db.commit()

    return AuthorizationResponse(
        decision="ALLOW",
        agent_id=request.agent_id,
        permission=permission_value,
        reason=reason_msg,
        risk_level=risk_level.value,
        credential_id=credential_id,
        expires_at=expires.isoformat(),
    )