"""Authorization lifecycle tests - Team A (cards #661 and #664).

Runs the real FastAPI app in-process against a throwaway database.
Install once:  pip install pytest httpx
Run from repo root:  python -m pytest TeamA/app/tests/test_lifecycle.py -v
"""
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))  # repo root

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402

from TeamA.app import database  # noqa: E402
from TeamA.app.models.database_models import CredentialDB  # noqa: E402


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("lifecycle")

    # importing main touches a db file in cwd, so do it inside the temp folder
    old = os.getcwd()
    os.chdir(tmp)
    try:
        from TeamA.app.main import app
    finally:
        os.chdir(old)

    # point every session (routes + approvals) at a fresh test db
    engine = create_engine(
        f"sqlite:///{tmp / 'test.db'}",
        connect_args={"check_same_thread": False},
    )
    database.SessionLocal.configure(bind=engine)
    database.Base.metadata.create_all(bind=engine)

    c = TestClient(app)
    for name, rtype in [
        ("public_file", "file"),
        ("company_email", "communication"),
        ("protected_record", "record"),
    ]:
        c.post("/resources", json={"name": name, "resource_type": rtype})
    return c


# ---------- helpers ----------

def new_agent(client, perms=()):
    aid = client.post(
        "/agents/", json={"name": "t", "description": "lifecycle test"}
    ).json()["agent_id"]
    for res, act in perms:
        client.post(
            "/permissions/assign",
            json={"agent_id": aid, "resource": res, "action": act},
        )
    return aid


def authorize(client, aid, res, act):
    return client.post(
        "/authorize", json={"agent_id": aid, "resource": res, "action": act}
    ).json()


def validate(client, cred, res, act, aid=None, consume=True):
    params = {
        "credential_id": cred,
        "resource": res,
        "action": act,
        "consume": consume,
    }
    if aid:
        params["agent_id"] = aid
    return client.post("/credentials/validate", params=params).json()


def approve(client, approval_id, approver="user-mgr-01"):
    return client.post(
        f"/approvals/{approval_id}/approve", params={"approver_id": approver}
    )


def deny(client, approval_id, approver="user-mgr-01"):
    return client.post(
        f"/approvals/{approval_id}/deny", params={"approver_id": approver}
    )


def pending_ids(client):
    return [p["approval_id"] for p in client.get("/approvals/pending").json()]


def expire(cred_id):
    # push expiry into the past instead of waiting 15 minutes
    db = database.SessionLocal()
    try:
        c = db.query(CredentialDB).filter(
            CredentialDB.credential_id == cred_id
        ).first()
        c.expires_at = (datetime.now() - timedelta(minutes=1)).isoformat()
        db.commit()
    finally:
        db.close()


def allowed_cred(client):
    """Agent with read permission -> returns (agent_id, credential_id)."""
    aid = new_agent(client, [("public_file", "read")])
    r = authorize(client, aid, "public_file", "read")
    assert r["decision"] == "ALLOW"
    return aid, r["credential_id"]


# ---------- allow / deny ----------

def test_allow_low_risk_issues_expiring_credential(client):
    aid = new_agent(client, [("public_file", "read")])
    r = authorize(client, aid, "public_file", "read")
    assert r["decision"] == "ALLOW" and r["risk_level"] == "LOW"
    assert r["credential_id"] and r["expires_at"]
    assert validate(client, r["credential_id"], "public_file", "read", aid)["valid"] is True


def test_deny_without_permission(client):
    aid = new_agent(client)
    r = authorize(client, aid, "public_file", "read")
    assert r["decision"] == "DENY" and r["credential_id"] is None


def test_deny_unregistered_resource(client):
    aid = new_agent(client, [("ghost_resource", "read")])
    r = authorize(client, aid, "ghost_resource", "read")
    assert r["decision"] == "DENY" and "does not exist" in r["reason"]


def test_deny_unknown_agent(client):
    r = authorize(client, "agent-nope", "public_file", "read")
    assert r["decision"] == "DENY" and r["credential_id"] is None


# ---------- require approval ----------

def test_high_risk_requires_approval_and_has_no_credential_yet(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    assert r["decision"] == "REQUIRE_APPROVAL" and r["risk_level"] == "HIGH"
    assert r["credential_id"] is None and r["approval_id"]
    assert r["approval_id"] in pending_ids(client)


def test_human_approves_credential_works_once(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    ok = approve(client, r["approval_id"]).json()
    cred = ok["credential_id"]
    assert validate(client, cred, "protected_record", "delete", aid)["valid"] is True
    assert validate(client, cred, "protected_record", "delete", aid)["valid"] is False
    # approving twice must not mint a second credential
    assert approve(client, r["approval_id"]).status_code == 400


def test_human_denies_no_credential_ever(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    assert deny(client, r["approval_id"]).json()["status"] == "denied"
    assert approve(client, r["approval_id"]).status_code == 400
    assert r["approval_id"] not in pending_ids(client)


# ---------- adversarial: who is allowed to approve ----------

def test_agent_cannot_approve_its_own_request(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    res = approve(client, r["approval_id"], approver=aid)
    assert res.status_code == 403 and "Self-approval" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)  # still waiting on a real human


def test_agent_cannot_deny_either(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    assert deny(client, r["approval_id"], approver=aid).status_code == 403
    assert r["approval_id"] in pending_ids(client)


def test_unknown_approver_is_rejected(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    res = approve(client, r["approval_id"], approver="user-nobody")
    assert res.status_code == 403 and "not a recognized human" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)


def test_missing_approver_is_rejected(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    assert client.post(f"/approvals/{r['approval_id']}/approve").status_code == 422
    assert r["approval_id"] in pending_ids(client)


def test_approver_without_authority_is_rejected(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    # user-dev-01 is a real human but can't touch protected records
    res = approve(client, r["approval_id"], approver="user-dev-01")
    assert res.status_code == 403 and "exceeds" in res.json()["detail"]
    assert r["approval_id"] in pending_ids(client)
    # the right human can still approve it afterwards
    assert approve(client, r["approval_id"], approver="user-mgr-01").status_code == 200


def test_approval_records_who_approved(client):
    aid = new_agent(client, [("protected_record", "delete")])
    r = authorize(client, aid, "protected_record", "delete")
    ok = approve(client, r["approval_id"]).json()
    assert ok["approved_by"] == "user-mgr-01"


# ---------- credential must fail when expired / revoked / replayed / mismatched ----------

def test_expired_credential_is_rejected(client):
    aid, cred = allowed_cred(client)
    expire(cred)
    res = validate(client, cred, "public_file", "read", aid)
    assert res["valid"] is False and res["reason"] == "credential expired"


def test_revoked_credential_is_rejected(client):
    aid, cred = allowed_cred(client)
    assert client.post(f"/credentials/{cred}/revoke").json()["status"] == "revoked"
    res = validate(client, cred, "public_file", "read", aid)
    assert res["valid"] is False and res["reason"] == "credential revoked"


def test_replayed_credential_is_rejected(client):
    aid, cred = allowed_cred(client)
    assert validate(client, cred, "public_file", "read", aid)["valid"] is True
    res = validate(client, cred, "public_file", "read", aid)
    assert res["valid"] is False and "replay" in res["reason"]


def test_mismatched_resource_action_or_agent_is_rejected(client):
    aid, cred = allowed_cred(client)
    other = new_agent(client)
    # right credential, wrong action / wrong resource / wrong agent
    assert validate(client, cred, "public_file", "delete", aid)["valid"] is False
    assert validate(client, cred, "protected_record", "read", aid)["valid"] is False
    assert validate(client, cred, "public_file", "read", other)["valid"] is False
    # failed attempts must not burn it - the real owner can still use it
    assert validate(client, cred, "public_file", "read", aid)["valid"] is True


def test_forged_credential_is_rejected(client):
    res = validate(client, "cred-forged", "public_file", "read")
    assert res["valid"] is False and res["reason"] == "credential not found"


def test_dry_run_does_not_consume(client):
    aid, cred = allowed_cred(client)
    assert validate(client, cred, "public_file", "read", aid, consume=False)["valid"] is True
    assert validate(client, cred, "public_file", "read", aid)["valid"] is True
    assert validate(client, cred, "public_file", "read", aid)["valid"] is False
