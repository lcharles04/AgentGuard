from fastapi import APIRouter, HTTPException
from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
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
    
    # 3. Check assigned permissions
    assigned_permissions = agent_permissions.get(request.agent_id, [])
    is_allowed = permission_value in assigned_permissions

    # 4. Return API contract decision response
    if is_allowed:
        return AuthorizationResponse(
            decision="ALLOW",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Agent possesses explicit permission for this action and resource."
        )
    else:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks required permission assignment."
        )
