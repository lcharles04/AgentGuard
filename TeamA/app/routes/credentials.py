from fastapi import APIRouter, HTTPException
from datetime import datetime

from TeamA.app.models.credential import Credential

router = APIRouter(prefix="/credentials", tags=["Credentials"])

# in-memory store, credential_id -> Credential
active_credentials = {}


def is_expired(cred: Credential) -> bool:
    return datetime.now() > datetime.fromisoformat(cred.expires_at)


@router.get("/{credential_id}")
def get_credential(credential_id: str):
    cred = active_credentials.get(credential_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    return {
        **cred.model_dump(),
        "expired": is_expired(cred),
        "valid": (not cred.revoked) and (not is_expired(cred)),
    }


@router.post("/{credential_id}/revoke")
def revoke_credential(credential_id: str):
    cred = active_credentials.get(credential_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    cred.revoked = True
    return {"status": "revoked", "credential_id": credential_id}


@router.post("/validate")
def validate_credential(credential_id: str, resource: str, action: str):
    cred = active_credentials.get(credential_id)
    if not cred:
        return {"valid": False, "reason": "credential not found"}
    if cred.revoked:
        return {"valid": False, "reason": "credential revoked"}
    if is_expired(cred):
        return {"valid": False, "reason": "credential expired"}
    if cred.resource != resource or cred.action != action:
        return {"valid": False, "reason": "credential does not match this resource/action"}
    return {"valid": True, "reason": "credential is valid for this resource/action"}
