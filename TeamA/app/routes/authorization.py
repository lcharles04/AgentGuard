from datetime import datetime, timedelta, timezone
import uuid
from typing import Tuple, Optional

from fastapi import APIRouter, Depends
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
    db: Session = Depends(get_db)
):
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
