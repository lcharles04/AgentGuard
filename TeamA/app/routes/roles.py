from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.database_models import (
    AgentDB,
    AgentRoleDB,
    RoleDB,
    RolePermissionDB,
)
from datetime import datetime, timezone
from pydantic import BaseModel
from TeamA.app.admin_auth import require_admin
from TeamA.app.models.database_models import RoleActivityDB

router = APIRouter(tags=["Roles"])


@router.get("/roles")
def get_roles(db: Session = Depends(get_db)):
    roles = db.query(RoleDB).all()

    return [
        {
            "name": role.name,
            "description": role.description,
            "permissions": [
                permission.action
                for permission in db.query(RolePermissionDB).filter(
                    RolePermissionDB.role_name == role.name
                ).all()
            ]
        }
        for role in roles
    ]


@router.get("/agents/{agent_id}/roles")
def get_agent_roles(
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

    assignments = db.query(AgentRoleDB).filter(
        AgentRoleDB.agent_id == agent_id
    ).all()

    return {
        "agent_id": agent_id,
        "roles": [assignment.role_name for assignment in assignments]
    }


class AgentRolesUpdate(BaseModel):
    roles: list[str]


@router.put("/agents/{agent_id}/roles")
def update_agent_roles(
    agent_id: str,
    request: AgentRolesUpdate,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    if len(request.roles) != len(set(request.roles)):
        raise HTTPException(
            status_code=400,
            detail="Duplicate roles are not allowed"
        )

    for role_name in request.roles:
        if db.get(RoleDB, role_name) is None:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid role: {role_name}"
            )

    existing = db.query(AgentRoleDB).filter(
        AgentRoleDB.agent_id == agent_id
    ).all()

    old_roles = {assignment.role_name for assignment in existing}
    new_roles = set(request.roles)

    try:
        for assignment in existing:
            db.delete(assignment)

        db.flush()

        for role_name in request.roles:
            db.add(AgentRoleDB(
                agent_id=agent_id,
                role_name=role_name
            ))

        timestamp = datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        )

        for role_name in sorted(new_roles - old_roles):
            db.add(RoleActivityDB(
                agent_id=agent_id,
                role=role_name,
                action="Role assigned",
                status="success",
                timestamp=timestamp
            ))

        for role_name in sorted(old_roles - new_roles):
            db.add(RoleActivityDB(
                agent_id=agent_id,
                role=role_name,
                action="Role removed",
                status="success",
                timestamp=timestamp
            ))

        db.commit()

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save agent roles"
        )

    return {
        "agent_id": agent_id,
        "roles": request.roles,
        "status": "saved"
    }


@router.get("/role-activity")
def get_role_activity(
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    activities = db.query(RoleActivityDB).order_by(
        RoleActivityDB.activity_id.desc()
    ).all()

    return {
        "activity": [
            {
                "agent_id": activity.agent_id,
                "role": activity.role,
                "action": activity.action,
                "status": activity.status,
                "timestamp": activity.timestamp
            }
            for activity in activities
        ]
    }
