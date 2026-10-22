from fastapi import APIRouter, HTTPException, Depends
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
import uuid

from TeamA.app.admin_auth import require_admin
from TeamA.app.database import get_db, SessionLocal
from TeamA.app.models.database_models import ApprovalDB, CredentialDB

router = APIRouter(prefix="/approvals", tags=["Approvals"])


def create_pending_approval(agent_id, resource, action, risk_level):
    approval_id = f"approval-{uuid.uuid4().hex[:8]}"

    db = SessionLocal()

    try:
        approval = ApprovalDB(
            approval_id=approval_id,
            agent_id=agent_id,
            resource=resource,
            action=action,
            risk_level=risk_level,
            requested_at=datetime.now().isoformat(),
            status="pending",
        )

        db.add(approval)
        db.commit()

    finally:
        db.close()

    return approval_id


@router.get("/pending")
def list_pending(db: Session = Depends(get_db)):
    approvals = db.query(ApprovalDB).filter(
        ApprovalDB.status == "pending"
    ).all()

    return [
        {
            "approval_id": approval.approval_id,
            "agent_id": approval.agent_id,
            "resource": approval.resource,
            "action": approval.action,
            "risk_level": approval.risk_level,
            "requested_at": approval.requested_at,
            "status": approval.status,
        }
        for approval in approvals
    ]


@router.post("/{approval_id}/approve")
def approve(
    approval_id: str,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    approval = db.query(ApprovalDB).filter(
        ApprovalDB.approval_id == approval_id
    ).first()

    if not approval:
        raise HTTPException(
            status_code=404,
            detail="Approval not found"
        )

    if approval.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Approval already {approval.status}"
        )

    approval.status = "approved"

    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.now()
    expires = issued_at + timedelta(minutes=15)

    credential = CredentialDB(
        credential_id=credential_id,
        agent_id=approval.agent_id,
        resource=approval.resource,
        action=approval.action,
        issued_at=issued_at.isoformat(),
        expires_at=expires.isoformat(),
        revoked=0,
    )

    db.add(credential)
    db.commit()

    return {
        "status": "approved",
        "approval_id": approval_id,
        "credential_id": credential_id,
        "expires_at": expires.isoformat(),
    }


@router.post("/{approval_id}/deny")
def deny(
    approval_id: str,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    approval = db.query(ApprovalDB).filter(
        ApprovalDB.approval_id == approval_id
    ).first()

    if not approval:
        raise HTTPException(
            status_code=404,
            detail="Approval not found"
        )

    if approval.status != "pending":
        raise HTTPException(
            status_code=400,
            detail=f"Approval already {approval.status}"
        )

    approval.status = "denied"
    db.commit()

    return {
        "status": "denied",
        "approval_id": approval_id
    }