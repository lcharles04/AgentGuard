import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from TeamA.app.routes.permissions import human_permissions

router = APIRouter(prefix="/delegations", tags=["Delegations"])
DB_PATH = Path(__file__).resolve().parent.parent.parent / "agentguard.db"


class DelegationCreate(BaseModel):
    delegation_id: str
    human_id: str
    agent_id: str
    resource: str
    action: str
    expires_at: Optional[str] = None


@router.post("", status_code=201)
def create_delegation(payload: DelegationCreate):
    requested_permission = f"{payload.resource}:{payload.action}"

    # 1. Check if delegating human exists in scope registry
    allowed_human_scope = human_permissions.get(payload.human_id)
    if allowed_human_scope is None:
        raise HTTPException(
            status_code=403,
            detail=f"Access Denied: Human '{payload.human_id}' is not authorized to delegate permissions.",
        )

    # 2. Scope Guardrail: Block privilege escalation
    if requested_permission not in allowed_human_scope:
        raise HTTPException(
            status_code=403,
            detail=f"Privilege Escalation Blocked: Human '{payload.human_id}' cannot delegate '{requested_permission}' because it exceeds their assigned scope.",
        )

    # 3. Store delegation in SQLite database
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO delegations (delegation_id, human_id, agent_id, resource, action, expires_at, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                payload.delegation_id,
                payload.human_id,
                payload.agent_id,
                payload.resource,
                payload.action,
                payload.expires_at,
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(
            status_code=400, detail="Delegation ID already exists or invalid agent reference."
        )
    finally:
        conn.close()

    return {
        "status": "created",
        "delegation_id": payload.delegation_id,
        "scope_verified": True,
    }


@router.delete("/{delegation_id}")
def revoke_delegation(delegation_id: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "UPDATE delegations SET active = 0 WHERE delegation_id = ?", (delegation_id,)
    )
    if cur.rowcount == 0:
        conn.close()
        raise HTTPException(
            status_code=404, detail=f"Delegation '{delegation_id}' not found."
        )
    conn.commit()
    conn.close()
    return {"status": "revoked", "delegation_id": delegation_id}
