
from datetime import datetime, timedelta, timezone
import os
from dotenv import load_dotenv

load_dotenv()

RUNTIME_SECRET = os.getenv("AGENTGUARD_RUNTIME_SECRET")
TRUSTED_AGENT_ID = os.getenv("AGENTGUARD_TRUSTED_AGENT_ID")

AGENT_SECRETS = {
    TRUSTED_AGENT_ID: RUNTIME_SECRET,
    "agent-280fc6c2": os.getenv("AGENTGUARD_EMAIL_AGENT_SECRET"),
    "agent-d6456cfa": os.getenv("AGENTGUARD_RECORDS_AGENT_SECRET"),
}

import uuid
from typing import Tuple, Optional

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
    AgentRoleDB,
    RolePermissionDB,
)
from TeamA.app.runtime_auth import verify_agent_runtime_secret
from TeamA.app.routes.approvals import create_pending_approval

router = APIRouter(prefix="/authorize", tags=["Authorization"])

ACTION_CATEGORIES = {
    "read": "Read",
    "search": "Read",
    "update": "Update",
    "create": "Update",
    "send": "Update",
    "delete": "Delete",
}


def check_role_permission(
    agent_id: str,
    action: str,
    db: Session
) -> bool:
    """Check whether an agent's assigned roles permit an action."""

    required_permission = ACTION_CATEGORIES.get(action.lower())

    # Unknown actions are denied by default.
    if required_permission is None:
        return False

    assignments = db.query(AgentRoleDB).filter(
        AgentRoleDB.agent_id == agent_id
    ).all()

    # No assigned role means no role-based access.
    if not assignments:
        return False

    role_names = [assignment.role_name for assignment in assignments]

    permission = db.query(RolePermissionDB).filter(
        RolePermissionDB.role_name.in_(role_names),
        RolePermissionDB.action == required_permission
    ).first()

    return permission is not None


def check_delegation(
    agent_id: str,
    resource: str,
    action: str,
    db: Session
) -> Tuple[bool, Optional[str]]:
    """Check for an active, non-expired human-to-agent delegation and return delegating human_id."""

    delegation = db.query(DelegationDB).filter(
        DelegationDB.agent_id == agent_id,
        DelegationDB.resource == resource,
        DelegationDB.action == action,
        DelegationDB.active == 1,
    ).first()

    if not delegation:
        return False, None

    if delegation.expires_at:
        try:
            # Handle ISO formatted strings with Z suffix cleanly
            exp_str = delegation.expires_at.replace("Z", "+00:00")
            expires_at = datetime.fromisoformat(exp_str)

            # Normalize naive datetimes to UTC comparison
            now = datetime.now(timezone.utc) if expires_at.tzinfo else datetime.utcnow()

            if now > expires_at:
                return False, None
        except ValueError:
            return False, None

    return True, delegation.human_id


@router.post("", response_model=AuthorizationResponse)
def authorize(
    request: AuthorizationRequest,
    x_runtime_secret: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    
    # Authenticate the requesting agent.
    expected_secret = AGENT_SECRETS.get(request.agent_id)

    if expected_secret is not None:
        # Existing agents use their configured runtime secrets.
        agent = db.get(AgentDB, request.agent_id)

        if agent is None or agent.status != "active":
            raise HTTPException(
                status_code=401,
                detail="Invalid or inactive agent."
            )

        if (
            not x_runtime_secret
            or not secrets.compare_digest(
                x_runtime_secret, expected_secret
            )
        ):
            raise HTTPException(
                status_code=401,
                detail="Unauthorized agent: invalid authentication."
            )
    else:
        # Newly registered agents use database-backed secrets.
        verify_agent_runtime_secret(
            request.agent_id,
            x_runtime_secret,
            db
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

    permission_value = f"{request.resource}:{request.action}"
    # Enforce role-based access control (RBAC).
    if not check_role_permission(
        request.agent_id,
        request.action,
        db
    ):
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent's assigned role does not permit this action.",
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

    # 3. Evaluate recent activity using trusted database records
    five_minutes_ago = datetime.now() - timedelta(minutes=5)

    recent_credentials = db.query(CredentialDB).filter(
        CredentialDB.agent_id == request.agent_id,
        CredentialDB.issued_at >= five_minutes_ago.isoformat()
    ).count()

    trusted_context = {
        "verified_unusual_activity": recent_credentials >= 5
    }

    # Classify risk using server-verified context
    risk_level = classify_risk(
        request.resource,
        request.action,
        trusted_context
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
    delegated_by_human = None

    if not has_direct_permission:
        has_delegated_permission, delegated_by_human = check_delegation(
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
        else f"Agent possesses valid delegated human permission from '{delegated_by_human}'."
    )

    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.utcnow()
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
