from pydantic import BaseModel


class PendingApproval(BaseModel):
    approval_id: str
    agent_id: str
    resource: str
    action: str
    risk_level: str
    requested_at: str
    status: str = "pending"  # pending | approved | denied
