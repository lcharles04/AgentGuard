from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime

class DelegationCreate(BaseModel):
    human_id: str
    agent_id: str
    permissions: List[str]  # e.g., ["database:read", "ticket:update"]
    expires_at: Optional[datetime] = None

class DelegationRecord(DelegationCreate):
    delegation_id: str
    active: bool = True
