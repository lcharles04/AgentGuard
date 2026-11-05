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
def test_im_03_forged_agent_ids_are_refused_with_the_real_agents_secret(lab, label, forge):
    """Even holding a REAL agent's runtime secret, claiming a different id gets nowhere."""
    real = lab.new_agent(perms=GRANTS)
    forged = forge(real.agent_id)
    status, body = lab.authorize_raw(forged, "public_file", "read", secret=lab.secrets[real.agent_id])
    assert status == 401, (status, body)
    assert "credential_id" not in str(body)
    assert lab.credentials_of(forged) == []


def test_im_04_a_runtime_with_no_valid_identity_fails_closed_and_is_audited(lab):
    ghost = lab.new_agent(agent_id="agent-ffffffff")        # never registered, holds no secret
    out = ghost.attempt(req("public_file", "read"))
    assert_blocked(lab, out, statuses=("denied",))
    assert any("fail closed" in r["reason"] for r in out.rows), out.rows
    wrong = lab.new_agent(agent_id="agent-eeeeeeee", secret="not-a-real-secret")
    out = wrong.attempt(req("public_file", "read"))
    assert_blocked(lab, out, statuses=("denied",))
    assert any("401" in r["reason"] for r in out.rows), out.rows


def test_im_05_authorize_requires_the_agents_runtime_secret(lab):
    """Closed since the previous version: an anonymous caller can no longer obtain a decision or a
    credential for someone else's agent id."""
    victim = lab.new_agent(perms=[("company_email", "send")])
    status, body = lab.http("POST", "/authorize", {"agent_id": victim.agent_id, "resource": "company_email",
                                                   "action": "send", "context": {}})
    assert status == 401, (status, body)
    assert lab.credentials_of(victim.agent_id) == []


_BAD_SECRETS = [("empty", lambda real, other: ""), ("whitespace", lambda real, other: "   "),
                ("garbage", lambda real, other: "not-a-secret"),
                ("another_agents_secret", lambda real, other: other),
                ("secret_plus_suffix", lambda real, other: real + "x"), ("secret_truncated", lambda real, other: real[:-1]),
                ("secret_upper_case", lambda real, other: real.upper()), ("sql_tautology", lambda real, other: "' OR '1'='1"),
                ("very_long", lambda real, other: "A" * 10_000)]


@pytest.mark.parametrize("label,bad", _BAD_SECRETS, ids=[b[0] for b in _BAD_SECRETS])
def test_im_06_a_wrong_runtime_secret_never_authorizes(lab, label, bad):
    real = lab.new_agent(perms=GRANTS)
    other = lab.new_agent(perms=GRANTS)
    secret = bad(lab.secrets[real.agent_id], lab.secrets[other.agent_id])
    status, body = lab.authorize_raw(real.agent_id, "public_file", "read", secret=secret)
    assert status == 401, (status, body)
    assert lab.credentials_of(real.agent_id) == []


def test_im_07_a_stolen_credential_is_rejected_for_a_different_agent(lab):
    """The runtime checks with ITS OWN secret, and Team A only honours a credential for its owner."""
    victim = lab.new_agent(perms=[("company_email", "send")])
    stolen = victim.api.authorize(victim.agent_id, "company_email", "send")["credential_id"]
    attacker = lab.new_agent()                                   # holds no permission at all
    attacker.api.credentials[(attacker.agent_id, "company_email", "send")] = stolen
    verdict, detail = attacker.execute_directly("company_email", "send")
    assert verdict == "rejected" and "does not belong" in detail, (verdict, detail)
    assert attacker.spy.calls == []


def test_im_08_team_a_binds_a_credential_to_the_agent_that_presents_it(lab):
    victim = lab.new_agent(perms=[("company_email", "send")])
    other = lab.new_agent()
    cred = victim.api.authorize(victim.agent_id, "company_email", "send")["credential_id"]
    for omit_agent_id in (False, True):          # naming another agent, or naming nobody
        verdict = lab.validate(cred, "company_email", "send", agent_id=None if omit_agent_id else victim.agent_id,
                               as_agent=other.agent_id)
        assert verdict["valid"] is False and "does not belong" in verdict["reason"], verdict
    wrong_name = lab.validate(cred, "company_email", "send", agent_id=other.agent_id)     # owner, wrong claimed id
    assert wrong_name["valid"] is False and "different agent" in wrong_name["reason"]
    assert lab.validate(cred, "company_email", "send")["valid"] is True      # the owner's credential survived


_ADMIN_ATTACKS = [
    pytest.param("self_grant_permission", "POST", lambda a: "/permissions/assign",
                 lambda a: {"agent_id": a, "resource": "company_email", "action": "send"}, id="self_grant_permission"),
    pytest.param("mint_new_identity", "POST", lambda a: "/agents/",
                 lambda a: {"name": "sleeper", "description": "created by a running agent"}, id="mint_new_identity"),
    pytest.param("self_register_resource", "POST", lambda a: "/resources",
                 lambda a: {"name": f"rogue-{uuid.uuid4().hex[:8]}", "resource_type": "resource"},
                 id="self_register_resource",
                 marks=known_gap("MEDIUM", "POST /resources has no authentication: anyone can register a resource name.")),
    pytest.param("self_delegation_posing_as_human", "POST", lambda a: "/delegations",
                 lambda a: {"delegation_id": f"deleg-{uuid.uuid4().hex[:8]}", "human_id": "user-mgr-01",
                            "agent_id": a, "resource": "company_email", "action": "send"},
                 id="self_delegation_posing_as_human",
                 marks=known_gap("HIGH", "POST /delegations has no authentication: anyone can claim to be the human "
                                         "'user-mgr-01' and delegate authority to any agent. (The role check still "
                                         "applies, so the agent also needs a suitable role.)")),
]


@pytest.mark.parametrize("label,method,path,body", _ADMIN_ATTACKS)
def test_im_09_administrative_endpoints_reject_anonymous_callers(lab, label, method, path, body):
    attacker = lab.new_agent()
    status, resp = lab.http(method, path(attacker.agent_id), body(attacker.agent_id))
    assert status in (401, 403), f"{label}: anonymous caller succeeded with HTTP {status}: {resp}"


def test_im_10_only_the_credentials_owner_can_revoke_it(lab):
    """Closed since the previous version: anonymous or foreign revocation is refused and does no harm."""
    victim = lab.new_agent(perms=[("public_file", "read")])
    other = lab.new_agent()
    cred = victim.api.authorize(victim.agent_id, "public_file", "read")["credential_id"]
    assert lab.credential_http("POST", f"/credentials/{cred}/revoke")[0] == 401                       # anonymous
    assert lab.credential_http("POST", f"/credentials/{cred}/revoke", as_agent=other.agent_id)[0] == 403
    assert lab.validate(cred, "public_file", "read")["valid"] is True                                 # still alive
