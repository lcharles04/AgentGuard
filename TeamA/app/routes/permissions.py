from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session

from TeamA.app.admin_auth import require_admin
from TeamA.app.database import get_db
from TeamA.app.models.permission import PermissionAssignment
from TeamA.app.models.database_models import AgentDB, PermissionDB

router = APIRouter(prefix="/permissions", tags=["Permissions"])

# Human authority scopes used to validate human-to-agent delegation.
# Direct agent permissions remain stored in the database.
human_permissions = {
    "user-mgr-01": [
        "public_file:read",
        "company_email:send",
        "protected_record:delete",
	"protected_record:read"
    ],
    "user-dev-01": [
        "public_file:read"
    ]
}

@router.post("/assign")
def assign_permission(
    permission: PermissionAssignment,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == permission.agent_id
    ).first()

    if not agent:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    existing_permission = db.query(PermissionDB).filter(
        PermissionDB.agent_id == permission.agent_id,
        PermissionDB.resource == permission.resource,
        PermissionDB.action == permission.action
    ).first()

    if not existing_permission:
        db_permission = PermissionDB(
            agent_id=permission.agent_id,
            resource=permission.resource,
            action=permission.action
        )
        db.add(db_permission)
        db.commit()

    return {
        "agent_id": permission.agent_id,
        "permission": f"{permission.resource}:{permission.action}",
        "status": "assigned"
    }


@router.get("/{agent_id}")
def get_permissions(
    agent_id: str,
    db: Session = Depends(get_db)
):
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == agent_id
    ).first()

    if not agent:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    permissions = db.query(PermissionDB).filter(
        PermissionDB.agent_id == agent_id
    ).all()

    return {
        "agent_id": agent_id,
        "permissions": [
            f"{permission.resource}:{permission.action}"
            for permission in permissions
        ]
    }


@router.get("/{agent_id}/check")
def check_permission(
    agent_id: str,
    resource: str,
    action: str,
    db: Session = Depends(get_db)
):
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == agent_id
    ).first()

    if not agent:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    permission = db.query(PermissionDB).filter(
        PermissionDB.agent_id == agent_id,
        PermissionDB.resource == resource,
        PermissionDB.action == action
    ).first()

    return {
        "agent_id": agent_id,
        "permission": f"{resource}:{action}",
        "allowed": permission is not None
    }