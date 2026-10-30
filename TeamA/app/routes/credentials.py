from fastapi import APIRouter, HTTPException, Depends, Header
from datetime import datetime
from typing import Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.database_models import CredentialDB
from TeamA.app.runtime_auth import verify_agent_runtime_secret
from TeamA.app.models.database_models import AgentDB

router = APIRouter(prefix="/credentials", tags=["Credentials"])


def verify_credential_access(
    x_runtime_secret: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    if not x_runtime_secret:
        raise HTTPException(
            status_code=401,
            detail="Missing authentication secret."
        )

    from hashlib import sha256
    from secrets import compare_digest

    supplied_hash = sha256(
        x_runtime_secret.encode("utf-8")
    ).hexdigest()

    agent = db.query(AgentDB).filter(
        AgentDB.runtime_secret_hash == supplied_hash,
        AgentDB.status == "active"
    ).first()

    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication secret."
        )

    return agent.agent_id

    # Support newly registered agents with database-backed secrets.
    supplied_hash = hashlib.sha256(
        x_runtime_secret.encode("utf-8")
    ).hexdigest()

    agent = db.query(AgentDB).filter(
        AgentDB.runtime_secret_hash == supplied_hash,
        AgentDB.status == "active"
    ).first()

    if agent is not None:
        return agent.agent_id

    raise HTTPException(
        status_code=401,
        detail="Invalid authentication secret."
    )


def is_expired(cred: CredentialDB) -> bool:
    return datetime.now() > datetime.fromisoformat(cred.expires_at)


@router.get("/{credential_id}")
def get_credential(
    credential_id: str,
    db: Session = Depends(get_db),
    authenticated: str = Depends(verify_credential_access)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        raise HTTPException(
            status_code=404,
            detail="Credential not found"
        )

    if cred.agent_id != authenticated:
        raise HTTPException(
            status_code=403,
            detail="You cannot access another agent's credential."
        )

    expired = is_expired(cred)

    return {
        "credential_id": cred.credential_id,
        "agent_id": cred.agent_id,
        "resource": cred.resource,
        "action": cred.action,
        "issued_at": cred.issued_at,
        "expires_at": cred.expires_at,
        "revoked": bool(cred.revoked),
        "used": bool(cred.used),
        "expired": expired,
        "valid": (not bool(cred.revoked)) and (not bool(cred.used)) and (not expired),
    }


@router.post("/{credential_id}/revoke")
def revoke_credential(
    credential_id: str,
    db: Session = Depends(get_db),
    authenticated: str = Depends(verify_credential_access)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        raise HTTPException(
            status_code=404,
            detail="Credential not found"
        )

    if cred.agent_id != authenticated:
        raise HTTPException(
        status_code=403,
        detail="You cannot revoke another agent's credential."
    )

    cred.revoked = 1
    db.commit()

    return {
        "status": "revoked",
        "credential_id": credential_id
    }


@router.post("/validate")
def validate_credential(
    credential_id: str,
    resource: str,
    action: str,
    agent_id: Optional[str] = None,
    consume: bool = True,
    db: Session = Depends(get_db),
    authenticated: str = Depends(verify_credential_access)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        return {"valid": False, "reason": "credential not found"}

    if cred.agent_id != authenticated:
        return {
            "valid": False,
            "reason": "credential does not belong to authenticated agent"
        }

    if bool(cred.revoked):
        return {"valid": False, "reason": "credential revoked"}

    if is_expired(cred):
        return {"valid": False, "reason": "credential expired"}

    if bool(cred.used):
        return {"valid": False, "reason": "credential already used (replay blocked)"}

    if agent_id is not None and cred.agent_id != agent_id:
        return {"valid": False, "reason": "credential was issued to a different agent"}

    if cred.resource != resource or cred.action != action:
        return {
            "valid": False,
            "reason": "credential does not match this resource/action"
        }

    if consume:
        # atomic flip 0 -> 1 so two parallel calls can't both succeed
        flipped = db.query(CredentialDB).filter(
            CredentialDB.credential_id == credential_id,
            func.coalesce(CredentialDB.used, 0) == 0
        ).update({"used": 1}, synchronize_session=False)
        db.commit()

        if flipped != 1:
            return {"valid": False, "reason": "credential already used (replay blocked)"}

    return {
        "valid": True,
        "reason": "credential is valid for this resource/action",
        "consumed": consume
    }
