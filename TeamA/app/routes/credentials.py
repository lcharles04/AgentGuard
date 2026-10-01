from fastapi import APIRouter, HTTPException, Depends
from datetime import datetime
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
        "expired": expired,
        "valid": (not bool(cred.revoked)) and (not expired),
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
    db: Session = Depends(get_db)
):
    cred = db.query(CredentialDB).filter(
        CredentialDB.credential_id == credential_id
    ).first()

    if not cred:
        return {
            "valid": False,
            "reason": "credential not found"
        }

    if bool(cred.revoked):
        return {
            "valid": False,
            "reason": "credential revoked"
        }

    if is_expired(cred):
        return {
            "valid": False,
            "reason": "credential expired"
        }

    if cred.resource != resource or cred.action != action:
        return {
            "valid": False,
            "reason": "credential does not match this resource/action"
        }

    return {
        "valid": True,
        "reason": "credential is valid for this resource/action"
    }