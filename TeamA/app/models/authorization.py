from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional

# Create router for Team A's domain
router = APIRouter(prefix="/authorize", tags=["Authorization"])

# Import shared state from the shared API file
from shared_api.api import agents_db, permissions_db


# --- Schemas ---
class AuthorizationRequest(BaseModel):
    agent_id: str
    action: str
    resource: str
    context: Optional[dict] = {}

class AuthorizationResponse(BaseModel):
    decision: str
    agent_id: str
    permission: str
    reason: str


# --- Endpoint ---
@router.post("", response_model=AuthorizationResponse)
def authorize_agent(request: AuthorizationRequest):
    # 1. Verify agent existence
    if request.agent_id not in agents_db:
        raise HTTPException(
            status_code=404,
            detail=f"Agent '{request.agent_id}' not found."
        )

    # 2. Build permission string (e.g., 'database:read')
    required_permission = f"{request.resource}:{request.action}"
    
    # 3. Retrieve agent's granted permissions
    assigned_permissions = permissions_db.get(request.agent_id, [])

    # 4. Evaluate access dynamically
    if required_permission in assigned_permissions:
        return AuthorizationResponse(
            decision="ALLOW",
            agent_id=request.agent_id,
            permission=required_permission,
            reason="Agent possesses explicit permission for this action and resource."
        )
    else:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=required_permission,
            reason=f"Agent '{request.agent_id}' lacks permission '{required_permission}'."
        )
