from datetime import datetime
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional

from TeamA.database import get_connection

router = APIRouter(prefix="/authorize", tags=["Authorization"])


from pydantic import BaseModel, Field
from typing import Optional

class AuthorizationRequest(BaseModel):
    agent_id: str
    action: str
    resource: str
    context: dict = Field(default_factory=dict)


class AuthorizationResponse(BaseModel):
    decision: str
    agent_id: str
    permission: str
    reason: str
    risk_level: str = "UNKNOWN"
    credential_id: Optional[str] = None
    expires_at: Optional[str] = None
    approval_id: Optional[str] = None
    # AI policy engine metadata (None when the request was stopped by a Python check)
    policy_engine: Optional[str] = None
    ai_decision: Optional[str] = None
    ai_risk_level: Optional[str] = None
    guardrails: list[str] = Field(default_factory=list)


@router.post("", response_model=AuthorizationResponse)
def authorize_agent(request: AuthorizationRequest):
    conn = get_connection()
    cursor = conn.cursor()

    # 1. Verify agent exists in agentguard.db
    cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (request.agent_id,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail=f"Agent '{request.agent_id}' not found.")

    required_permission = f"{request.resource}:{request.action}"

    # 2. Check Direct Permissions
    cursor.execute("""
        SELECT 1 FROM permissions 
        WHERE agent_id = ? AND resource = ? AND action = ?
    """, (request.agent_id, request.resource, request.action))
    
    if cursor.fetchone():
        conn.close()
        return AuthorizationResponse(
            decision="ALLOW",
            agent_id=request.agent_id,
            permission=required_permission,
            reason="Agent possesses explicit direct permission."
        )

    # 3. Check Human-to-Agent Delegations
    now_iso = datetime.now().isoformat()
    cursor.execute("""
        SELECT human_id FROM delegations 
        WHERE agent_id = ? AND resource = ? AND action = ? AND active = 1 
        AND (expires_at IS NULL OR expires_at > ?)
    """, (request.agent_id, request.resource, request.action, now_iso))
    
    delegation = cursor.fetchone()
    conn.close()

    if delegation:
        human_id = delegation[0]
        return AuthorizationResponse(
            decision="ALLOW",
            agent_id=request.agent_id,
            permission=required_permission,
            reason=f"Authorized via delegated authority from human '{human_id}'."
        )

    # 4. Deny if neither matches
    return AuthorizationResponse(
        decision="DENY",
        agent_id=request.agent_id,
        permission=required_permission,
        reason=f"Agent '{request.agent_id}' lacks direct or delegated permission for '{required_permission}'."
    )
