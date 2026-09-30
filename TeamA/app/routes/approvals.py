from fastapi import APIRouter, HTTPException
from datetime import datetime, timedelta
import uuid

from TeamA.app.models.approval import PendingApproval
from TeamA.app.models.credential import Credential
from TeamA.app.routes.credentials import active_credentials

router = APIRouter(prefix="/approvals", tags=["Approvals"])

# in-memory store, approval_id -> PendingApproval
pending_approvals = {}


def create_pending_approval(agent_id, resource, action, risk_level):
    approval_id = f"approval-{uuid.uuid4().hex[:8]}"
    pending_approvals[approval_id] = PendingApproval(
        approval_id=approval_id,
        agent_id=agent_id,
        resource=resource,
        action=action,
        risk_level=risk_level,
        requested_at=datetime.now().isoformat(),
    )
    return approval_id


@router.get("/pending")
def list_pending():
    return [a for a in pending_approvals.values() if a.status == "pending"]


@router.post("/{approval_id}/approve")
def approve(approval_id: str):
    approval = pending_approvals.get(approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval not found")
    if approval.status != "pending":
        raise HTTPException(status_code=400, detail=f"Approval already {approval.status}")

    approval.status = "approved"

    # human signed off - issue a short-lived credential now
    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.now()
    expires = issued_at + timedelta(minutes=15)
    active_credentials[credential_id] = Credential(
        credential_id=credential_id,
        agent_id=approval.agent_id,
        resource=approval.resource,
        action=approval.action,
        issued_at=issued_at.isoformat(),
        expires_at=expires.isoformat(),
    )

    return {
        "status": "approved",
        "approval_id": approval_id,
        "credential_id": credential_id,
        "expires_at": expires.isoformat(),
    }


@router.post("/{approval_id}/deny")
def deny(approval_id: str):
    approval = pending_approvals.get(approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval not found")
    if approval.status != "pending":
        raise HTTPException(status_code=400, detail=f"Approval already {approval.status}")
    approval.status = "denied"
    return {"status": "denied", "approval_id": approval_id}
