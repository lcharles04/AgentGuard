from pydantic import BaseModel
from datetime import datetime
from typing import Optional


class Agent(BaseModel):
    agent_id: str
    name: str
    description: Optional[str] = None
    status: str = "active"
    created_at: datetime


class AgentCreate(BaseModel):
    name: str
    description: Optional[str] = None