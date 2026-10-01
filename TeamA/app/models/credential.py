from pydantic import BaseModel


class Credential(BaseModel):
    credential_id: str
    agent_id: str
    resource: str
    action: str
    issued_at: str
    expires_at: str
    revoked: bool = False
