
from datetime import datetime, timedelta, timezone

import uuid
from typing import Tuple, Optional

import secrets
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.authorization import AuthorizationRequest, AuthorizationResponse
from TeamA.app.models.risk import classify_risk, RiskLevel
from TeamA.app.models.database_models import (
    AgentDB,
    PermissionDB,
    ResourceDB,
    CredentialDB,
    DelegationDB,
    AgentRoleDB,
    RolePermissionDB,
)
from TeamA.app.runtime_auth import verify_agent_runtime_secret
from TeamA.app.routes.approvals import create_pending_approval
from TeamA.app.policy_engine import PolicyRequest, evaluate_request

router = APIRouter(prefix="/authorize", tags=["Authorization"])

ACTION_CATEGORIES = {
    "read": "Read",
    "search": "Read",
    "update": "Update",
    "create": "Update",
    "send": "Update",
    "delete": "Delete",
}


def check_role_permission(
    agent_id: str,
    action: str,
    db: Session
) -> bool:
    """Check whether an agent's assigned roles permit an action."""

    required_permission = ACTION_CATEGORIES.get(action.lower())

    # Unknown actions are denied by default.
    if required_permission is None:
        return False

    assignments = db.query(AgentRoleDB).filter(
        AgentRoleDB.agent_id == agent_id
    ).all()

    # No assigned role means no role-based access.
    if not assignments:
        return False

    role_names = [assignment.role_name for assignment in assignments]

    permission = db.query(RolePermissionDB).filter(
        RolePermissionDB.role_name.in_(role_names),
        RolePermissionDB.action == required_permission
    ).first()

    return permission is not None


def check_delegation(
    agent_id: str,
    resource: str,
    action: str,
    db: Session
) -> Tuple[bool, Optional[str]]:
    """Check for an active, non-expired human-to-agent delegation and return delegating human_id."""

    delegation = db.query(DelegationDB).filter(
        DelegationDB.agent_id == agent_id,
        DelegationDB.resource == resource,
        DelegationDB.action == action,
        DelegationDB.active == 1,
    ).first()

    if not delegation:
        return False, None

    if delegation.expires_at:
        try:
            # Handle ISO formatted strings with Z suffix cleanly
            exp_str = delegation.expires_at.replace("Z", "+00:00")
            expires_at = datetime.fromisoformat(exp_str)

            # Normalize naive datetimes to UTC comparison
            now = datetime.now(timezone.utc) if expires_at.tzinfo else datetime.utcnow()

            if now > expires_at:
                return False, None
        except ValueError:
            return False, None

    return True, delegation.human_id


@router.post("", response_model=AuthorizationResponse)
def authorize(
    request: AuthorizationRequest,
    x_runtime_secret: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    # Authenticate every agent using its database-backed runtime secret.
    verify_agent_runtime_secret(
        request.agent_id,
        x_runtime_secret,
        db
    )

    # 1. Validate agent exists in database
    agent = db.query(AgentDB).filter(
        AgentDB.agent_id == request.agent_id
    ).first()

    if not agent:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=f"{request.resource}:{request.action}",
            reason="Access denied: Agent identity does not exist.",
            risk_level="UNKNOWN",
        )

    # 2. Validate resource exists first so we can classify risk accurately
    resource = db.query(ResourceDB).filter(
        ResourceDB.name == request.resource,
        ResourceDB.status == "active"
    ).first()

    if not resource:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=f"{request.resource}:{request.action}",
            reason="Access denied: Requested resource does not exist.",
            risk_level="UNKNOWN",
        )

    # 3. Evaluate risk early once the resource is confirmed valid
    five_minutes_ago = datetime.now() - timedelta(minutes=5)
    recent_credentials = db.query(CredentialDB).filter(
        CredentialDB.agent_id == request.agent_id,
        CredentialDB.issued_at >= five_minutes_ago.isoformat()
    ).count()

    trusted_context = {
        "verified_unusual_activity": recent_credentials >= 5
    }

    risk_level = classify_risk(
        request.resource,
        request.action,
        trusted_context
    )
    permission_value = f"{request.resource}:{request.action}"

    # 4. Enforce role-based access control (RBAC).
    if not check_role_permission(
        request.agent_id,
        request.action,
        db
    ):
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent's assigned role does not permit this action.",
            risk_level=risk_level.value,
        )

    # 5. Check direct database permission
    direct_permission = db.query(PermissionDB).filter(
        PermissionDB.agent_id == request.agent_id,
        PermissionDB.resource == request.resource,
        PermissionDB.action == request.action
    ).first()

    has_direct_permission = direct_permission is not None

    # 6. Check delegated permission if direct permission is absent
    has_delegated_permission = False
    delegated_by_human = None

    if not has_direct_permission:
        has_delegated_permission, delegated_by_human = check_delegation(
            request.agent_id,
            request.resource,
            request.action,
            db
        )

    if not has_direct_permission and not has_delegated_permission:
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: Agent lacks direct or delegated human permission assignment.",
            risk_level=risk_level.value,
        )

    # 7. AI policy engine decides ALLOW / DENY / REQUIRE_APPROVAL and risk.
    #    It only runs for requests that passed every Python check above, and
    #    its answer is validated and guardrailed in Python (policy_engine.py).
    roles = tuple(
        a.role_name for a in db.query(AgentRoleDB).filter(
            AgentRoleDB.agent_id == request.agent_id
        ).all()
    )

    policy = evaluate_request(PolicyRequest(
        agent_id=request.agent_id,
        agent_name=agent.name,
        resource=request.resource,
        resource_type=resource.resource_type,
        action=request.action,
        permission_source="direct" if has_direct_permission else "delegated",
        delegated_by=delegated_by_human,
        roles=roles,
        recent_credentials_5min=recent_credentials,
        verified_unusual_activity=trusted_context["verified_unusual_activity"],
    ))

    # Permission basis is written by Python, not the AI.
    basis = (
        "direct permission"
        if has_direct_permission
        else f"delegated by human '{delegated_by_human}'"
    )
    reason_msg = (
        policy.explanation
        if policy.engine == "rules"
        else f"{policy.explanation} (Permission basis: {basis}.)"
    )

    policy_fields = {
        "policy_engine": policy.engine,
        "ai_decision": policy.ai_decision,
        "ai_risk_level": policy.ai_risk_level,
        "guardrails": policy.guardrails,
    }

    if policy.decision == "DENY":
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason=reason_msg,
            risk_level=policy.risk_level,
            **policy_fields,
        )

    if policy.decision == "REQUIRE_APPROVAL":
        approval_id = create_pending_approval(
            request.agent_id,
            request.resource,
            request.action,
            policy.risk_level,
        )

        return AuthorizationResponse(
            decision="REQUIRE_APPROVAL",
            agent_id=request.agent_id,
            permission=permission_value,
            reason=reason_msg,
            risk_level=policy.risk_level,
            approval_id=approval_id,
            **policy_fields,
        )

    if policy.decision != "ALLOW":  # defensive: unknown value never allows
        return AuthorizationResponse(
            decision="DENY",
            agent_id=request.agent_id,
            permission=permission_value,
            reason="Access denied: policy engine returned an unknown decision.",
            risk_level="HIGH",
            **policy_fields,
        )

    # 8. Allowed actions receive a short-lived, single-use credential
    credential_id = f"cred-{uuid.uuid4().hex[:8]}"
    issued_at = datetime.now(timezone.utc).replace(tzinfo=None)
    expires = issued_at + timedelta(minutes=15)

    db_credential = CredentialDB(
        credential_id=credential_id,
        agent_id=request.agent_id,
        resource=request.resource,
        action=request.action,
        issued_at=issued_at.isoformat(),
        expires_at=expires.isoformat(),
        revoked=0,
    )

    db.add(db_credential)
    db.commit()

    return AuthorizationResponse(
        decision="ALLOW",
        agent_id=request.agent_id,
        permission=permission_value,
        reason=reason_msg,
        risk_level=policy.risk_level,
        credential_id=credential_id,
        expires_at=expires.isoformat(),
        **policy_fields,
    )