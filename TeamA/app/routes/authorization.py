from fastapi import APIRouter, HTTPException
from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
from TeamA.app.models.risk import classify_risk, RiskLevel
from TeamA.app.routes.agents import agents
from TeamA.app.routes.permissions import agent_permissions

router = APIRouter(prefix="/authorize", tags=["Authorization"])

@router.post("", response_model=AuthorizationResponse)
def authorize(request: AuthorizationRequest):
    # 1. Validate agent exists
    if request.agent_id not in agents:
        raise HTTPException(
            status_code=404,
            detail=f"Agent '{request.agent_id}' not found"
        )

    # 2. Format requested permission
    permission_value = f"{request.resource}:{request.action}"

    # 3. Classify risk for this action (US3)
    risk_level = classify_risk(request.resource, request.action)

    # 4. Check assigned permissions
    assigned_permissions = agent_permissions.get(request.agent_id, [])
    is_allowed = permission_value in assigned_permissions

    # 5. No permission = deny, no matter the risk
    if not is_allowed:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks required permission assignment.",
            risk_level=risk_level.value
        )

    # 6. Has permission, but high-risk actions still need a human
    if risk_level == RiskLevel.HIGH:
        return AuthorizationResponse(
            decision="REQUIRE_APPROVAL",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Agent has permission, but this action is high-risk and requires human approval.",
            risk_level=risk_level.value
        )

    # 7. Has permission, low/medium risk - allow it
    return AuthorizationResponse(
        decision="ALLOW",
        agent_id=request.agent_id,
        permission=permission_value,
        reason="Agent possesses explicit permission for this action and resource.",
        risk_level=risk_level.value
    )
