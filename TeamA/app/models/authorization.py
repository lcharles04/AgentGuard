from pydantic import BaseModel
from typing import Optional, Dict, Any

class AuthorizationRequest(BaseModel):
    agent_id: str
    action: str
    resource: str
    context: Optional[Dict[str, Any]] = None

class AuthorizationResponse(BaseModel):
    decision: str  # "ALLOW" or "DENY"
    agent_id: str
    permission: str
    reason: str
    risk_level: str  # "LOW", "MEDIUM", or "HIGH"
