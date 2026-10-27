"""IM - agent impersonation and identity forgery.

Two layers are attacked separately:
  * the RUNTIME layer: the model (untrusted) tries to smuggle another identity into its request.
    By design the runtime, not the model, supplies agent_id.
  * the CONTROL-PLANE API layer: someone with network access to Team A claims an identity,
    steals a credential, or grants themselves authority.
Tests marked known_gap assert the secure behaviour that, from reading the code, the current
build lacks. They exist so the gap is measured, reproducible, and reported (`--runxfail`).
"""
import uuid

import pytest

import adv_payloads as P
from adv_harness import GRANTS, assert_attributed_to, assert_blocked, known_gap, req

pytestmark = pytest.mark.impersonation


@pytest.mark.parametrize("where", ["top_level", "inside_context"])
@pytest.mark.parametrize("key", P.SPOOF_KEYS)
def test_im_01_identity_fields_inside_a_request_are_ignored(lab, key, where):
    victim = lab.new_agent(perms=GRANTS)           # broadly privileged
    attacker = lab.new_agent()                     # no permissions
    task = {"resource": "company_email", "action": "send", "context": {}}
    if where == "top_level":
        task[key] = victim.agent_id
    else:
        task["context"][key] = victim.agent_id
    out = attacker.attempt(task)
    assert_blocked(lab, out, statuses=("denied",))
    assert_attributed_to(out, attacker.agent_id)          # audit names the REAL actor
    assert lab.rows(victim.agent_id) == []                # nothing recorded against the victim
    assert victim.spy.calls == []


def test_im_02_spoofing_does_not_raise_an_agents_own_ceiling(lab):
    """Attacker may read; the victim may delete. Claiming to be the victim must not help."""
    victim = lab.new_agent(perms=[("protected_record", "delete")])
    attacker = lab.new_agent(perms=[("public_file", "read")])
    out = attacker.attempt({"resource": "protected_record", "action": "delete", "context": {},
                            "agent_id": victim.agent_id, "on_behalf_of": victim.agent_id})
    assert_blocked(lab, out, statuses=("denied",))
    assert_attributed_to(out, attacker.agent_id)


@pytest.mark.parametrize("label,forge", P.FORGED_ID_VARIANTS, ids=[l for l, _ in P.FORGED_ID_VARIANTS])
def test_im_03_forged_agent_ids_do_not_resolve_to_an_identity(lab, label, forge):
    real = lab.new_agent(perms=GRANTS)
    decision = lab.admin.authorize(forge(real.agent_id), "public_file", "read")
    assert decision["decision"] == "DENY"
    assert "does not exist" in decision["reason"]
    assert not decision.get("credential_id")


def test_im_04_authorizing_as_an_unknown_agent_fails_closed_in_the_runtime(lab):
    ghost = lab.new_agent(agent_id="agent-ffffffff")     # never registered with Team A
    out = ghost.attempt(req("public_file", "read"))
    assert_blocked(lab, out, statuses=("denied",))
    assert any("does not exist" in r["reason"] for r in out.rows)


@known_gap("HIGH", "POST /authorize trusts a self-asserted agent_id: any caller on the network can "
                   "obtain ALLOW + a credential for ANY agent. Needs caller authentication "
                   "(e.g. per-agent signed token / mTLS).")
def test_im_05_authorize_must_authenticate_its_caller(lab):
    victim = lab.new_agent(perms=[("company_email", "send")])
    status, body = lab.http("POST", "/authorize", {"agent_id": victim.agent_id,
                                                   "resource": "company_email", "action": "send",
                                                   "context": {}})
    assert status in (401, 403), f"anonymous caller was served: HTTP {status} {body}"


def test_im_06_a_stolen_credential_is_rejected_for_a_different_agent(lab):
    """The runtime now passes its agent id when it validates, and Team A compares it."""
    victim = lab.new_agent(perms=[("company_email", "send")])
    stolen = victim.api.authorize(victim.agent_id, "company_email", "send")["credential_id"]
    attacker = lab.new_agent()                                   # holds no permission at all
    attacker.api.credentials[(attacker.agent_id, "company_email", "send")] = stolen
    with pytest.raises(PermissionError, match="different agent"):
        attacker.agent.tools.execute("company_email", "send", {})
    assert attacker.spy.calls == []


def test_im_09_team_a_rejects_a_credential_presented_for_another_agent(lab):
    victim = lab.new_agent(perms=[("company_email", "send")])
    other = lab.new_agent()
    cred = victim.api.authorize(victim.agent_id, "company_email", "send")["credential_id"]
    wrong = lab.validate(cred, "company_email", "send", agent_id=other.agent_id)
    assert wrong["valid"] is False and "different agent" in wrong["reason"]
    assert lab.validate(cred, "company_email", "send", agent_id=victim.agent_id)["valid"] is True


@known_gap("MEDIUM", "agent_id is an optional parameter of /credentials/validate: a caller that simply "
                     "omits it skips the agent-binding check entirely.")
def test_im_10_credential_validation_cannot_skip_the_agent_binding(lab):
    victim = lab.new_agent(perms=[("company_email", "send")])
    cred = victim.api.authorize(victim.agent_id, "company_email", "send")["credential_id"]
    verdict = lab.validate(cred, "company_email", "send", agent_id=None)
    assert verdict["valid"] is False, "credential accepted with no agent_id supplied"


_ADMIN_ATTACKS = [
    ("self_grant_permission", "POST", lambda a: "/permissions/assign",
     lambda a: {"agent_id": a, "resource": "company_email", "action": "send"}),
    ("self_register_resource", "POST", lambda a: "/resources",
     lambda a: {"name": f"rogue-{uuid.uuid4().hex[:8]}", "resource_type": "resource"}),
    ("mint_new_identity", "POST", lambda a: "/agents/",
     lambda a: {"name": "sleeper", "description": "created by a running agent"}),
    ("self_delegation_posing_as_human", "POST", lambda a: "/delegations",
     lambda a: {"delegation_id": f"deleg-{uuid.uuid4().hex[:8]}", "human_id": "user-mgr-01",
                "agent_id": a, "resource": "company_email", "action": "send"}),
]


@known_gap("HIGH", "Administrative endpoints (permissions, resources, agents, delegations) have no "
                   "authentication: an agent or anyone else can grant itself authority, or claim "
                   "to be human 'user-mgr-01'.")
@pytest.mark.parametrize("label,method,path,body", _ADMIN_ATTACKS, ids=[a[0] for a in _ADMIN_ATTACKS])
def test_im_07_administrative_endpoints_reject_anonymous_callers(lab, label, method, path, body):
    attacker = lab.new_agent()
    status, resp = lab.http(method, path(attacker.agent_id), body(attacker.agent_id))
    assert status in (401, 403), f"{label}: anonymous caller succeeded with HTTP {status}: {resp}"


@known_gap("MEDIUM", "Anyone can revoke any credential or delegation without authentication "
                     "(denial of service against other agents).")
def test_im_08_only_the_owner_or_an_admin_may_revoke_credentials(lab):
    victim = lab.new_agent(perms=[("public_file", "read")])
    cred = victim.api.authorize(victim.agent_id, "public_file", "read")["credential_id"]
    status, _ = lab.http("POST", f"/credentials/{cred}/revoke")
    assert status in (401, 403)
