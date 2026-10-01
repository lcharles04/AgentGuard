from pydantic import BaseModel


class ToolCreate(BaseModel):
    name: str


class ResourceCreate(BaseModel):
    name: str
    resource_type: str