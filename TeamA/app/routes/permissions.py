from fastapi import APIRouter, HTTPException

from TeamA.app.models.permission import PermissionAssignment
from TeamA.app.routes.agents import agents

router = APIRouter(prefix="/permissions", tags=["Permissions"])

# Mapping of agent IDs to direct permissions
agent_permissions = {
    "agent-finance-01": ["audit_logs:read"],
    "agent-hr-01": ["employee_records:read"]
}

# Mapping of human IDs to delegatable authority scopes
human_permissions = {
    "user-mgr-01": [
        "payroll_ledger:export",
        "audit_logs:read",
        "reports:generate"
    ],
    "user-dev-01": [
        "code_repo:push",
        "audit_logs:read"
    ]
}


@router.post("/assign")
def assign_permission(permission: PermissionAssignment):
    if permission.agent_id not in agents:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    permission_value = f"{permission.resource}:{permission.action}"

    if permission.agent_id not in agent_permissions:
        agent_permissions[permission.agent_id] = []

    if permission_value not in agent_permissions[permission.agent_id]:
        agent_permissions[permission.agent_id].append(permission_value)

    return {
        "agent_id": permission.agent_id,
        "permission": permission_value,
        "status": "assigned"
    }


@router.get("/{agent_id}")
def get_permissions(agent_id: str):
    if agent_id not in agents:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return {
        "agent_id": agent_id,
        "permissions": agent_permissions.get(agent_id, [])
    }


@router.get("/{agent_id}/check")
def check_permission(agent_id: str, resource: str, action: str):
    if agent_id not in agents:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    permission_value = f"{resource}:{action}"
    permissions = agent_permissions.get(agent_id, [])

    return {
        "agent_id": agent_id,
        "permission": permission_value,
        "allowed": permission_value in permissions
    }
