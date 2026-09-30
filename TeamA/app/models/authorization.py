from datetime import datetime
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional

# Import Team A's database connection
from TeamA.database import get_connection

router = APIRouter(prefix="/authorize", tags=["Authorization"])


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


@router.post("", response_model=AuthorizationResponse)
def authorize_agent(request: AuthorizationRequest):
    conn = get_connection()
    cursor = conn.cursor()

    # 1. Check if agent exists
    cursor.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (request.agent_id,))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail=f"Agent '{request.agent_id}' not found.")

    required_permission = f"{request.resource}:{request.action}"

    # 2. Check Direct Agent Permissions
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
            reason="Agent possesses direct permission."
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

    # 4. Deny access if no permission or delegation matches
    return AuthorizationResponse(
        decision="DENY",
        agent_id=request.agent_id,
        permission=required_permission,
        reason=f"Agent '{request.agent_id}' lacks direct or delegated permission."
    )
