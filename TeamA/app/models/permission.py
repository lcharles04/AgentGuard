from pydantic import BaseModel


class Permission(BaseModel):
    resource: str
    action: str


class PermissionAssignment(BaseModel):
    agent_id: str
    resource: str
    action: str