from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
from TeamA.app.models.risk import classify_risk, RiskLevel
from TeamA.app.models.database_models import AgentDB, PermissionDB, ResourceDB


router = APIRouter(prefix="/authorize", tags=["Authorization"])


@router.post("", response_model=AuthorizationResponse)
def authorize(
    request: AuthorizationRequest,
    db: Session = Depends(get_db)
):
    # 1. Validate agent exists
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == request.agent_id
    ).first()

    if not agent:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=f"{request.resource}:{request.action}",
            reason="Access denied: Agent identity does not exist.",
            risk_level="UNKNOWN"
        )

    # 2. Format requested permission
    permission_value = f"{request.resource}:{request.action}"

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
            risk_level="UNKNOWN"
        )

    # 3. Classify risk for this action (US3)
    risk_level = classify_risk(
        request.resource,
        request.action
    )

    # 4. Check assigned permissions in database
    permission = db.query(PermissionDB).filter(
        PermissionDB.agent_id == request.agent_id,
        PermissionDB.resource == request.resource,
        PermissionDB.action == request.action
    ).first()

    # 5. No permission = deny
    if not permission:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks required permission assignment.",
            risk_level=risk_level.value
        )

    # 6. High-risk actions require human approval
    if risk_level == RiskLevel.HIGH:
        return AuthorizationResponse(
            decision="REQUIRE_APPROVAL",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Agent has permission, but this action is high-risk and requires human approval.",
            risk_level=risk_level.value
        )

    # 7. Permission + low/medium risk = allow
    return AuthorizationResponse(
        decision="ALLOW",
        agent_id=request.agent_id,
        permission=permission_value,
        reason="Agent possesses explicit permission for this action and resource.",
        risk_level=risk_level.value
    )