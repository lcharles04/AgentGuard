from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.database_models import AgentDB, DelegationDB
from TeamA.app.routes.permissions import human_permissions

router = APIRouter(prefix="/delegations", tags=["Delegations"])


class DelegationCreate(BaseModel):
    delegation_id: str
    human_id: str
    agent_id: str
    resource: str
    action: str
    expires_at: Optional[str] = None


@router.post("", status_code=201)
def create_delegation(
    payload: DelegationCreate,
    db: Session = Depends(get_db)
):
    requested_permission = f"{payload.resource}:{payload.action}"

    # 1. Verify the human is allowed to delegate permissions
    allowed_human_scope = human_permissions.get(payload.human_id)

    if allowed_human_scope is None:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Access Denied: Human '{payload.human_id}' "
                "is not authorized to delegate permissions."
            ),
        )

    # 2. Prevent privilege escalation
    if requested_permission not in allowed_human_scope:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Privilege Escalation Blocked: Human "
                f"'{payload.human_id}' cannot delegate "
                f"'{requested_permission}' because it exceeds "
                "their assigned scope."
            ),
        )

    # 3. Verify the agent exists
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == payload.agent_id
    ).first()

    if not agent:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    # 4. Prevent duplicate delegation IDs
    existing = db.query(DelegationDB).filter(
        DelegationDB.delegation_id == payload.delegation_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=400,
            detail="Delegation ID already exists."
        )

    # 5. Store delegation in the main AgentGuard database
    delegation = DelegationDB(
        delegation_id=payload.delegation_id,
        human_id=payload.human_id,
        agent_id=payload.agent_id,
        resource=payload.resource,
        action=payload.action,
        expires_at=payload.expires_at,
        active=1,
        created_at=datetime.now().isoformat(),
    )

    db.add(delegation)
    db.commit()

    return {
        "status": "created",
        "delegation_id": payload.delegation_id,
        "scope_verified": True,
    }


@router.delete("/{delegation_id}")
def revoke_delegation(
    delegation_id: str,
    db: Session = Depends(get_db)
):
    delegation = db.query(DelegationDB).filter(
        DelegationDB.delegation_id == delegation_id
    ).first()

    if not delegation:
        raise HTTPException(
            status_code=404,
            detail=f"Delegation '{delegation_id}' not found."
        )

    delegation.active = 0
    db.commit()

    return {
        "status": "revoked",
        "delegation_id": delegation_id
    }