from fastapi import APIRouter, HTTPException, Depends
from datetime import datetime
from typing import Optional
from sqlalchemy import func
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.database_models import CredentialDB

router = APIRouter(prefix="/credentials", tags=["Credentials"])


def is_expired(cred: CredentialDB) -> bool:
    return datetime.now() > datetime.fromisoformat(cred.expires_at)


@router.get("/{credential_id}")
def get_credential(
    credential_id: str,
    db: Session = Depends(get_db)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        raise HTTPException(
            status_code=404,
            detail="Credential not found"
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
    db: Session = Depends(get_db)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        raise HTTPException(
            status_code=404,
            detail="Credential not found"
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
    agent_id: Optional[str] = None,  # if given, must match the agent it was issued to
    consume: bool = True,            # False = dry run, doesn't burn the credential
    db: Session = Depends(get_db)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        return {"valid": False, "reason": "credential not found"}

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
