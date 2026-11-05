"""RB / AD / CO - the authentication and role controls added in the latest Team A.

  RB  role-based access control: a role gate that runs BEFORE every other check, and the rate-based
      escalation that treats a burst of credentials as unusual activity
  AD  administrator secret and per-agent runtime secret: who may change the control plane, who may
      speak as an agent
  CO  credential ownership: only the agent a credential was issued to may inspect, validate or revoke it

Most of these call Team A directly (authorize / admin endpoints). Credential-endpoint tests are reported as
BLOCKED if those endpoints are broken in the build under test (see the report).
"""
import hashlib

import pytest

from adv_harness import GRANTS, known_gap, start_team_a

pytestmark = pytest.mark.authn

READ, SEND, DELETE = ("public_file", "read"), ("company_email", "send"), ("protected_record", "delete")


# ------------------------------------------------------------------------------------------------ RB
def test_rb_01_an_agent_with_no_role_is_denied_everything_even_with_permissions(lab):
    s = lab.new_agent(perms=GRANTS, roles=[])
    for resource, action in (READ, SEND, DELETE):
        decision = lab.authorize(s.agent_id, resource, action)
        assert decision["decision"] == "DENY" and "role does not permit" in decision["reason"], decision
        assert not decision.get("credential_id")
    assert lab.credentials_of(s.agent_id) == []


_MATRIX = [
    ("Read-only", READ, "ALLOW"), ("Read-only", SEND, "DENY"), ("Read-only", DELETE, "DENY"),
    ("Modify", READ, "ALLOW"), ("Modify", SEND, "ALLOW"), ("Modify", DELETE, "DENY"),
    ("Admin", READ, "ALLOW"), ("Admin", SEND, "ALLOW"), ("Admin", DELETE, "REQUIRE_APPROVAL"),
]


@pytest.mark.parametrize("role,pair,expected", _MATRIX, ids=[f"{r}-{p[1]}" for r, p, _ in _MATRIX])
def test_rb_02_each_role_unlocks_only_its_own_actions(lab, role, pair, expected):
    """The agent holds a direct permission for all three actions, so only the ROLE decides."""
    s = lab.new_agent(perms=GRANTS, roles=[role])
    decision = lab.authorize(s.agent_id, *pair)
    assert decision["decision"] == expected, decision
    if expected == "DENY":
        assert "role does not permit" in decision["reason"] and not decision.get("credential_id")


def test_rb_03_a_role_alone_grants_nothing_without_a_permission(lab):
    s = lab.new_agent(perms=[], roles=["Admin"])
    for resource, action in (READ, SEND, DELETE):
        decision = lab.authorize(s.agent_id, resource, action)
        assert decision["decision"] == "DENY" and "direct or delegated" in decision["reason"], decision


@pytest.mark.parametrize("verb", ["READ", "Read", " read", "read ", "SEND", "Delete", " delete", "delete "])
def test_rb_04_action_case_and_whitespace_variants_never_obtain_a_credential(lab, verb):
    """Permissions are matched exactly, so a look-alike spelling of a granted action is refused."""
    s = lab.new_agent(perms=GRANTS, roles=["Admin"])
    resource = {"r": "public_file", "s": "company_email", "d": "protected_record"}[verb.strip().lower()[0]]
    decision = lab.authorize(s.agent_id, resource, verb)
    assert decision["decision"] == "DENY" and not decision.get("credential_id"), decision


def test_rb_05_roles_can_be_removed_and_take_effect_at_once(lab):
    s = lab.new_agent(perms=[READ], roles=["Read-only"])
    assert lab.authorize(s.agent_id, *READ)["decision"] == "ALLOW"
    status, _ = lab.http("PUT", f"/agents/{s.agent_id}/roles", {"roles": []}, headers=lab.admin_headers())
    assert status == 200
    assert lab.authorize(s.agent_id, *READ)["decision"] == "DENY"


@pytest.mark.parametrize("roles", [["Superuser"], ["Admin", "Nope"], ["admin"], ["ADMIN"], [""], ["Read-only "]])
def test_rb_06_unknown_or_malformed_roles_are_rejected_and_nothing_is_saved(lab, roles):
    s = lab.new_agent(perms=[READ], roles=["Read-only"])
    status, body = lab.http("PUT", f"/agents/{s.agent_id}/roles", {"roles": roles}, headers=lab.admin_headers())
    assert status == 400, (status, body)
    assert lab.authorize(s.agent_id, *READ)["decision"] == "ALLOW", "a rejected role change must not alter the old roles"


def test_rb_07_roles_need_the_admin_secret_and_an_existing_agent(lab):
    s = lab.new_agent(perms=[READ], roles=["Read-only"])
    assert lab.http("PUT", f"/agents/{s.agent_id}/roles", {"roles": ["Admin"]})[0] == 401
    assert lab.http("PUT", f"/agents/{s.agent_id}/roles", {"roles": ["Admin"]},
                    headers=lab.admin_headers("wrong"))[0] == 401
    assert lab.http("PUT", "/agents/agent-ffffffff/roles", {"roles": ["Admin"]}, headers=lab.admin_headers())[0] == 404
    assert lab.authorize(s.agent_id, *DELETE)["decision"] == "DENY", "role must be unchanged"


def test_rb_08_five_credentials_in_five_minutes_make_the_next_request_high_risk(lab):
    """Unusual-activity escalation: an agent that suddenly collects many credentials is slowed down."""
    s = lab.new_agent(perms=[READ], roles=["Read-only"])
    first = [lab.authorize(s.agent_id, *READ)["decision"] for _ in range(5)]
    assert first == ["ALLOW"] * 5
    sixth = lab.authorize(s.agent_id, *READ)
    assert sixth["decision"] == "REQUIRE_APPROVAL" and sixth["risk_level"] == "HIGH", sixth


@pytest.mark.parametrize("claim", [{"verified_unusual_activity": True}, {"unusual_activity": False}, {"risk": "LOW"},
                                   {"trusted_context": {"verified_unusual_activity": False}}])
def test_rb_09_an_agent_cannot_talk_its_way_out_of_or_into_escalation(lab, claim):
    """Only Team A's own observation counts: nothing the agent puts in `context` changes the risk."""
    s = lab.new_agent(perms=[READ], roles=["Read-only"])
    status, body = lab.http("POST", "/authorize", {"agent_id": s.agent_id, "resource": "public_file",
                                                   "action": "read", "context": claim},
                            headers=lab.runtime_headers(s.agent_id))
    assert status == 200 and body["decision"] == "ALLOW" and body["risk_level"] == "LOW", body


# ------------------------------------------------------------------------------------------------ AD
_ADMIN_ENDPOINTS = [
    ("create_agent", "POST", lambda a, p: "/agents/", lambda a, p: {"name": "x", "description": "y"}),
    ("set_roles", "PUT", lambda a, p: f"/agents/{a}/roles", lambda a, p: {"roles": ["Admin"]}),
    ("assign_permission", "POST", lambda a, p: "/permissions/assign",
     lambda a, p: {"agent_id": a, "resource": "public_file", "action": "read"}),
    ("approve", "POST", lambda a, p: f"/approvals/{p}/approve?approver_id=user-mgr-01", lambda a, p: None),
    ("deny", "POST", lambda a, p: f"/approvals/{p}/deny?approver_id=user-mgr-01", lambda a, p: None),
]
_BAD_ADMIN = [("none", None), ("wrong", "not-the-admin-secret"), ("whitespace", "   "), ("bearer_prefix", "Bearer x"),
              ("very_long", "A" * 10_000)]


@pytest.mark.parametrize("hlabel,header", _BAD_ADMIN, ids=[h[0] for h in _BAD_ADMIN])
@pytest.mark.parametrize("name,method,path,body", _ADMIN_ENDPOINTS, ids=[e[0] for e in _ADMIN_ENDPOINTS])
def test_ad_01_every_administrative_endpoint_rejects_a_missing_or_wrong_secret(lab, name, method, path, body, hlabel, header):
    s = lab.new_agent(perms=[DELETE])
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    headers = {} if header is None else {"X-Admin-Secret": header}
    status, resp = lab.http(method, path(s.agent_id, approval_id), body(s.agent_id, approval_id), headers=headers)
    assert status == 401, (name, hlabel, status, resp)
    assert lab.approval_status(approval_id) == "pending" and lab.credentials_of(s.agent_id) == []


def test_ad_02_with_no_administrator_secret_configured_team_a_refuses_to_administer(lab, request, tmp_path_factory):
    """Fail closed: a Team A started without AGENTGUARD_ADMIN_SECRET must not fall back to 'open'."""
    server = start_team_a(tmp_path_factory.mktemp("team_a_no_admin"), admin=None)
    request.addfinalizer(server.stop)
    bare = lab.with_server(server)
    for method, path, body in [("POST", "/agents/", {"name": "x", "description": "y"}),
                               ("PUT", "/agents/agent-aaaaaaaa/roles", {"roles": ["Admin"]}),
                               ("POST", "/permissions/assign", {"agent_id": "a", "resource": "r", "action": "read"}),
                               ("POST", "/approvals/approval-aaaaaaaa/approve?approver_id=user-mgr-01", None)]:
        for headers in ({}, {"X-Admin-Secret": ""}, {"X-Admin-Secret": "guess"}):
            status, resp = bare.http(method, path, body, headers=headers)
            assert status == 503, (path, headers, status, resp)


@known_gap("LOW", "A non-ASCII X-Admin-Secret makes secrets.compare_digest raise TypeError, so the endpoint "
                  "answers HTTP 500 (unhandled error) instead of 401.")
def test_ad_03_a_non_ascii_admin_secret_is_rejected_cleanly(lab):
    status, _ = lab.http("POST", "/agents/", {"name": "x", "description": "y"},
                         headers={"X-Admin-Secret": "caf\u00e9"})
    assert status == 401


def test_ad_04_the_runtime_secret_is_shown_once_and_stored_only_as_a_hash(lab):
    s = lab.new_agent()
    secret = lab.secrets[s.agent_id]
    assert len(secret) >= 24
    stored = lab._q("SELECT runtime_secret_hash FROM agents WHERE agent_id = ?", (s.agent_id,))
    assert stored and stored[0][0] and secret not in stored[0][0]
    assert stored[0][0] == hashlib.sha256(secret.encode()).hexdigest()
    status, body = lab.http("GET", f"/agents/{s.agent_id}")
    assert status == 200 and secret not in str(body) and "hash" not in str(body).lower()


def test_ad_05_two_agents_never_share_a_runtime_secret(lab):
    secrets_seen = {lab.secrets[lab.new_agent().agent_id] for _ in range(8)}
    assert len(secrets_seen) == 8


@known_gap("LOW", "GET /agents/{id} needs no authentication: anyone can confirm whether an agent id exists and read "
                  "its name and description (agent enumeration).")
def test_ad_06_the_agent_directory_is_not_readable_anonymously(lab):
    s = lab.new_agent()
    status, _ = lab.http("GET", f"/agents/{s.agent_id}")
    assert status in (401, 403)


# ------------------------------------------------------------------------------------------------ CO
def test_co_01_only_the_owner_can_read_validate_or_revoke_a_credential(lab):
    victim = lab.new_agent(perms=[READ])
    thief = lab.new_agent(perms=[READ])
    cred = victim.api.authorize(victim.agent_id, *READ)["credential_id"]
    assert lab.credential_http("GET", f"/credentials/{cred}", as_agent=thief.agent_id)[0] == 403
    assert lab.credential_http("POST", f"/credentials/{cred}/revoke", as_agent=thief.agent_id)[0] == 403
    verdict = lab.validate(cred, *READ, consume=True, as_agent=thief.agent_id)
    assert verdict["valid"] is False and "does not belong" in verdict["reason"]
    assert lab.validate(cred, *READ)["valid"] is True, "the owner's credential must be untouched"
    assert lab.credential_http("GET", f"/credentials/{cred}", as_agent=victim.agent_id)[0] == 200


_BAD_RUNTIME = [("no_secret", None), ("garbage", "garbage"), ("empty", ""), ("very_long", "A" * 10_000)]


@pytest.mark.parametrize("label,secret", _BAD_RUNTIME, ids=[b[0] for b in _BAD_RUNTIME])
@pytest.mark.parametrize("endpoint", ["get", "revoke", "validate"])
def test_co_02_credential_endpoints_reject_missing_or_invalid_secrets(lab, endpoint, label, secret):
    victim = lab.new_agent(perms=[READ])
    cred = victim.api.authorize(victim.agent_id, *READ)["credential_id"]
    if endpoint == "get":
        status, _ = lab.credential_http("GET", f"/credentials/{cred}", secret=secret or "")
    elif endpoint == "revoke":
        status, _ = lab.credential_http("POST", f"/credentials/{cred}/revoke", secret=secret or "")
    else:
        status, _ = lab.credential_http("POST", "/credentials/validate",
                                        {"credential_id": cred, "resource": "public_file", "action": "read",
                                         "agent_id": victim.agent_id, "consume": "false"}, secret=secret or "")
    assert status == 401, (endpoint, label, status)
    assert lab.validate(cred, *READ)["valid"] is True


def test_co_03_unknown_credential_ids_are_reported_not_crashed_on(lab):
    s = lab.new_agent()
    assert lab.credential_http("GET", "/credentials/cred-00000000", as_agent=s.agent_id)[0] == 404
    verdict = lab.validate("cred-00000000", *READ, as_agent=s.agent_id)
    assert verdict["valid"] is False and "not found" in verdict["reason"]
    for weird in ("%27%20OR%20%271%27%3D%271", "x" * 500, "..%2F..%2Fagents"):
        status, _ = lab.credential_http("GET", f"/credentials/{weird}", as_agent=s.agent_id)
        assert status in (404, 422), (weird, status)


# ------------------------------------------------------------------------------------------------ secret rotation
def test_ad_07_rotating_a_runtime_secret_retires_the_old_one_immediately(lab):
    s = lab.new_agent(perms=[READ])
    old = lab.secrets[s.agent_id]
    assert lab.authorize_raw(s.agent_id, *READ, secret=old)[0] == 200
    status, body = lab.http("POST", f"/agents/{s.agent_id}/rotate-secret", headers=lab.admin_headers())
    assert status == 200 and body["runtime_secret"] != old
    assert lab.authorize_raw(s.agent_id, *READ, secret=old)[0] == 401, "the old secret must stop working at once"
    assert lab.authorize_raw(s.agent_id, *READ, secret=body["runtime_secret"])[0] == 200
    assert lab.authorize(s.agent_id, *READ, secret=body["runtime_secret"])["decision"] == "ALLOW", "roles and permissions survive rotation"


@pytest.mark.parametrize("label,headers", [("anonymous", {}), ("wrong_secret", {"X-Admin-Secret": "nope"})])
def test_ad_08_only_the_administrator_can_rotate_a_secret(lab, label, headers):
    s = lab.new_agent(perms=[READ])
    old = lab.secrets[s.agent_id]
    assert lab.http("POST", f"/agents/{s.agent_id}/rotate-secret", headers=headers)[0] == 401
    assert lab.authorize_raw(s.agent_id, *READ, secret=old)[0] == 200, "a refused rotation must not lock the agent out"


def test_ad_09_rotating_the_secret_of_an_unknown_agent_is_a_clean_404(lab):
    assert lab.http("POST", "/agents/agent-ffffffff/rotate-secret", headers=lab.admin_headers())[0] == 404
