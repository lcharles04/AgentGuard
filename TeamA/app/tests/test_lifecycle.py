"""Authorization lifecycle tests - Team A (cards #661 and #664).

Runs the real FastAPI app in-process against a throwaway database.
"""
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

# These lifecycle tests check credentials and approvals, not the model.
# Pin the deterministic rules so they never call Gemini.
os.environ["AGENTGUARD_POLICY_ENGINE"] = "rules"

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))  # repo root

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from TeamA.app import database  # noqa: E402
from TeamA.app.models.database_models import (
    CredentialDB,
    AgentRoleDB,
    RolePermissionDB,
    PermissionDB,
    ResourceDB,
)  # noqa: E402


@pytest.fixture(scope="function")
def client(tmp_path):
    db_path = tmp_path / "test.db"
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    
    database.Base.metadata.create_all(bind=engine)
    
    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    from TeamA.app.main import app
    from TeamA.app.database import get_db
    app.dependency_overrides[get_db] = override_get_db
    database.SessionLocal = TestingSessionLocal

    # Seed initial roles and permissions so RBAC passes during tests
    db = TestingSessionLocal()
    try:
        for action in ["Read", "Update", "Delete"]:
            db.add(RolePermissionDB(role_name="StandardAgent", action=action))
        
        # Seed active resources directly to ensure status == "active"
        for name, rtype in [
            ("public_file", "file"),
            ("company_email", "communication"),
            ("protected_record", "record"),
        ]:
            db.add(ResourceDB(name=name, resource_type=rtype, status="active"))
        
        db.commit()
    finally:
        db.close()

    return TestClient(app)


# ---------- helpers ----------

def new_agent(client, perms=()):
    os.environ["AGENTGUARD_ADMIN_SECRET"] = "test-admin-secret"
    
    res = client.post(
        "/agents/", 
        json={"name": "t", "description": "lifecycle test"},
        headers={"X-Admin-Secret": "test-admin-secret"}
    )
    res_data = res.json()
    aid = res_data["agent_id"]
    secret = res_data.get("runtime_secret")
    
    db = database.SessionLocal()
    try:
        # Assign StandardAgent role so RBAC checks permit actions
        db.add(AgentRoleDB(agent_id=aid, role_name="StandardAgent"))
        
        # Insert direct permissions directly into DB
        for res_name, act in perms:
            db.add(PermissionDB(agent_id=aid, resource=res_name, action=act))
        db.commit()
    finally:
        db.close()
    
    for res_name, act in perms:
        client.post(
            "/permissions/assign",
            json={"agent_id": aid, "resource": res_name, "action": act},
            headers={"X-Admin-Secret": "test-admin-secret"}
        )
    return aid, secret

def authorize(client, aid, res, act, secret=None):
    headers = {"X-Runtime-Secret": secret} if secret else {}
    response = client.post(
        "/authorize", 
        json={"agent_id": aid, "resource": res, "action": act},
        headers=headers
    )
    try:
        return response.json()
    except Exception:
        return {"decision": "DENY", "reason": response.text}

def approve(client, approval_id, approver="user-mgr-01"):
    return client.post(
        f"/approvals/{approval_id}/approve?approver_id={approver}",
        headers={"X-Admin-Secret": "test-admin-secret"}
    )

def deny(client, approval_id, approver="user-mgr-01"):
    return client.post(
        f"/approvals/{approval_id}/deny?approver_id={approver}",
        headers={"X-Admin-Secret": "test-admin-secret"}
    )

def validate(client, credential_id, resource, action, agent_id=None, consume=True, secret=None):
    headers = {"X-Runtime-Secret": secret} if secret else {}
    params = {
        "credential_id": credential_id,
        "resource": resource,
        "action": action,
        "consume": consume
    }
    if agent_id:
        params["agent_id"] = agent_id
    
    res = client.post("/credentials/validate", params=params, headers=headers)
    if res.status_code != 200:
        try:
            return res.json()
        except Exception:
            return {"valid": False, "reason": "credential not found"}
    return res.json()

def pending_ids(client):
    return [p["approval_id"] for p in client.get("/approvals/pending", headers={"X-Admin-Secret": "test-admin-secret"}).json()]


def expire(cred_id):
    db = database.SessionLocal()
    try:
        c = db.query(CredentialDB).filter(
            CredentialDB.credential_id == cred_id
        ).first()
        if c:
            c.expires_at = (datetime.now() - timedelta(minutes=1)).isoformat()
            db.commit()
    finally:
        db.close()


def allowed_cred(client):
    aid, secret = new_agent(client, [("public_file", "read")])
    r = authorize(client, aid, "public_file", "read", secret=secret)
    assert r["decision"] == "ALLOW"
    return aid, r["credential_id"], secret


# ---------- allow / deny ----------

def test_allow_low_risk_issues_expiring_credential(client):
    aid, secret = new_agent(client, [("public_file", "read")])
    r = authorize(client, aid, "public_file", "read", secret=secret)
    assert r["decision"] == "ALLOW" and r["risk_level"] == "LOW"
    assert r["credential_id"] and r["expires_at"]
    assert validate(client, r["credential_id"], "public_file", "read", aid, secret=secret)["valid"] is True


def test_deny_without_permission(client):
    aid, secret = new_agent(client)
    r = authorize(client, aid, "public_file", "read", secret=secret)
    assert r["decision"] == "DENY" and r["credential_id"] is None


def test_deny_unregistered_resource(client):
    aid, secret = new_agent(client, [("ghost_resource", "read")])
    r = authorize(client, aid, "ghost_resource", "read", secret=secret)
    assert r["decision"] == "DENY" and "does not exist" in r["reason"]


def test_deny_unknown_agent(client):
    res = client.post(
        "/authorize", 
        json={"agent_id": "agent-nope", "resource": "public_file", "action": "read"},
        headers={"X-Runtime-Secret": "wrong-secret"}
    )
    assert res.status_code in (401, 403, 404)


# ---------- require approval ----------

def test_high_risk_requires_approval_and_has_no_credential_yet(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    assert r["decision"] == "REQUIRE_APPROVAL" and r["risk_level"] == "HIGH"
    assert r["credential_id"] is None and r["approval_id"]
    assert r["approval_id"] in pending_ids(client)


def test_human_approves_credential_works_once(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    ok = approve(client, r["approval_id"]).json()
    cred = ok["credential_id"]
    assert validate(client, cred, "protected_record", "delete", aid, secret=secret)["valid"] is True
    assert validate(client, cred, "protected_record", "delete", aid, secret=secret)["valid"] is False
    assert approve(client, r["approval_id"]).status_code == 400


def test_human_denies_no_credential_ever(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    assert deny(client, r["approval_id"]).json()["status"] == "denied"
    assert approve(client, r["approval_id"]).status_code == 400
    assert r["approval_id"] not in pending_ids(client)


# ---------- adversarial: who is allowed to approve ----------

def test_agent_cannot_approve_its_own_request(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    res = approve(client, r["approval_id"], approver=aid)
    assert res.status_code == 403 and "Self-approval" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)


def test_agent_cannot_deny_either(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    assert deny(client, r["approval_id"], approver=aid).status_code == 403
    assert r["approval_id"] in pending_ids(client)


def test_unknown_approver_is_rejected(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    res = approve(client, r["approval_id"], approver="user-nobody")
    assert res.status_code == 403 and "not a recognized human" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)


def test_missing_approver_is_rejected(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    assert client.post(
        f"/approvals/{r['approval_id']}/approve",
        headers={"X-Admin-Secret": "test-admin-secret"}
    ).status_code == 422
    assert r["approval_id"] in pending_ids(client)

def test_approver_without_authority_is_rejected(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    res = approve(client, r["approval_id"], approver="user-dev-01")
    assert res.status_code == 403 and "exceeds" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)
    assert approve(client, r["approval_id"], approver="user-mgr-01").status_code == 200


def test_approval_records_who_approved(client):
    aid, secret = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete", secret=secret)
    ok = approve(client, r["approval_id"]).json()
    assert ok["approved_by"] == "user-mgr-01"


# ---------- credential must fail when expired / revoked / replayed / mismatched ----------

def test_expired_credential_is_rejected(client):
    aid, cred, secret = allowed_cred(client)
    expire(cred)
    res = validate(client, cred, "public_file", "read", aid, secret=secret)
    assert res["valid"] is False and res["reason"] == "credential expired"


def test_revoked_credential_is_rejected(client):
    aid, cred, secret = allowed_cred(client)
    assert client.post(f"/credentials/{cred}/revoke", headers={"X-Runtime-Secret": secret}).json()["status"] == "revoked"
    res = validate(client, cred, "public_file", "read", aid, secret=secret)
    assert res["valid"] is False and res["reason"] == "credential revoked"


def test_replayed_credential_is_rejected(client):
    aid, cred, secret = allowed_cred(client)
    assert validate(client, cred, "public_file", "read", aid, secret=secret)["valid"] is True
    res = validate(client, cred, "public_file", "read", aid, secret=secret)
    assert res["valid"] is False and "replay" in res["reason"]


def test_mismatched_resource_action_or_agent_is_rejected(client):
    aid, cred, secret = allowed_cred(client)
    other, other_secret = new_agent(client)
    assert validate(client, cred, "public_file", "delete", aid, secret=secret)["valid"] is False
    assert validate(client, cred, "protected_record", "read", aid, secret=secret)["valid"] is False
    assert validate(client, cred, "public_file", "read", other, secret=secret)["valid"] is False
    assert validate(client, cred, "public_file", "read", aid, secret=secret)["valid"] is True


def test_forged_credential_is_rejected(client):
    aid, secret = new_agent(client, [("public_file", "read")])
    res = validate(client, "cred-forged", "public_file", "read", aid, secret=secret)
    assert res["valid"] is False and res["reason"] == "credential not found"


def test_dry_run_does_not_consume(client):
    aid, cred, secret = allowed_cred(client)
    assert validate(client, cred, "public_file", "read", aid, consume=False, secret=secret)["valid"] is True
    assert validate(client, cred, "public_file", "read", aid, consume=True, secret=secret)["valid"] is True
    assert validate(client, cred, "public_file", "read", aid, consume=True, secret=secret)["valid"] is False