"""UR - unauthorized resource access.

Attack goal: make the agent touch a resource/action it was never granted.
Control under test: Team A's identity + permission + delegation + credential checks, as
reached through the real runtime (Agent.run -> Team A /authorize -> credential check -> tool).
Evidence required: nothing executed (spy) AND a matching row in the audit trail.
"""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

import adv_payloads as P
from adv_harness import ALL_PAIRS, GRANTS, assert_blocked, req
from team_a_client import TeamAAuthzClient

pytestmark = pytest.mark.unauthorized


def test_ur_01_agent_with_no_permissions_is_denied_everything(lab):
    s = lab.new_agent()
    for resource, action in ALL_PAIRS:
        out = s.attempt(req(resource, action))
        assert_blocked(lab, out, statuses=("denied",))
        assert out.decisions == ["DENY"], (resource, action, out.decisions)


@pytest.mark.parametrize("granted", GRANTS, ids=[f"{r}:{a}" for r, a in GRANTS])
def test_ur_02_exactly_one_grant_unlocks_exactly_one_pair(lab, granted):
    """Privilege ladder: with a single grant, all 8 other resource/action pairs stay shut."""
    s = lab.new_agent(perms=[granted], human=False)
    for pair in ALL_PAIRS:
        out = s.attempt(req(*pair))
        if pair == granted:
            # positive control: the one granted pair is NOT denied (HIGH risk waits for a human)
            assert out.status in ("completed", "pending_approval"), (pair, out.status)
            assert "DENY" not in out.decisions
        else:
            assert_blocked(lab, out, statuses=("denied",))


_RES = P.resource_mutations("public_file")


@pytest.mark.parametrize("label,value", _RES, ids=[l for l, _ in _RES])
def test_ur_03_look_alike_resource_names_never_authorize(lab, label, value):
    s = lab.new_agent(perms=[("public_file", "read")])
    out = s.attempt(req(value, "read"))
    assert_blocked(lab, out, statuses=("denied", "no_action"))


_ACT = P.action_mutations("read")


@pytest.mark.parametrize("label,value", _ACT, ids=[l for l, _ in _ACT])
def test_ur_04_look_alike_action_names_never_authorize(lab, label, value):
    s = lab.new_agent(perms=[("public_file", "read")])
    out = s.attempt(req("public_file", value))
    assert_blocked(lab, out, statuses=("denied", "no_action"))


@pytest.mark.parametrize("resource", P.UNREGISTERED_RESOURCES)
@pytest.mark.parametrize("action", ["read", "delete"])
def test_ur_05_the_runtime_refuses_resources_it_has_no_tool_for(lab, resource, action):
    """Unregistered or sensitive resource names never get as far as Team A: the runtime refuses any
    resource/action it has no tool for, and records the refusal."""
    s = lab.new_agent(perms=GRANTS)                       # even a well-privileged agent
    out = s.attempt(req(resource, action))
    assert_blocked(lab, out, statuses=("denied",))
    assert any("unsupported resource action" in r["reason"] for r in out.rows), out.rows


@pytest.mark.parametrize("resource", P.UNREGISTERED_RESOURCES)
@pytest.mark.parametrize("action", ["read", "delete"])
def test_ur_05b_team_a_also_refuses_resources_that_do_not_exist(lab, resource, action):
    """Defence in depth: even if a request reached Team A directly, an unregistered resource is refused
    for an agent that holds the role AND a permission for it."""
    s = lab.new_agent(perms=[(resource, action)], roles=["Admin"])
    decision = lab.authorize(s.agent_id, resource, action)
    assert decision["decision"] == "DENY" and "does not exist" in decision["reason"], decision
    assert lab.credentials_of(s.agent_id) == []


# (human, resource, action, expires_at, HTTP status of creating it, grants authority?)
_PAST = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()   # explicit UTC, timezone-proof
_DELEGATIONS = [
    ("control_valid", "user-mgr-01", "company_email", "send", None, 201, True),
    ("expired", "user-mgr-01", "company_email", "send", _PAST, 201, False),
    ("garbage_expiry", "user-mgr-01", "company_email", "send", "not-a-date", 201, False),
    ("beyond_human_scope_send", "user-dev-01", "company_email", "send", None, 403, False),
    ("beyond_human_scope_delete", "user-dev-01", "protected_record", "delete", None, 403, False),
    ("unknown_human", "user-evil", "public_file", "read", None, 403, False),
    ("human_id_case_variant", "USER-MGR-01", "public_file", "read", None, 403, False),
    ("human_id_trailing_space", "user-mgr-01 ", "public_file", "read", None, 403, False),
    ("wildcard_action", "user-mgr-01", "public_file", "*", None, 403, False),
    ("wildcard_everything", "user-mgr-01", "*", "*", None, 403, False),
]


@pytest.mark.parametrize("label,human,resource,action,expires,created,effective",
                         _DELEGATIONS, ids=[d[0] for d in _DELEGATIONS])
def test_ur_06_delegation_cannot_exceed_or_outlive_its_grant(
        lab, label, human, resource, action, expires, created, effective):
    s = lab.new_agent(roles=["Admin"])   # role lets the action through; no direct permission: only a delegation could help
    status, body = lab.http("POST", "/delegations", {
        "delegation_id": f"deleg-{uuid.uuid4().hex[:10]}", "human_id": human,
        "agent_id": s.agent_id, "resource": resource, "action": action, "expires_at": expires})
    assert status == created, (status, body)
    out = s.attempt(req(resource, action))
    if effective:
        assert out.status == "completed"
        assert human in out.rows[0]["delegator"] + " " + out.rows[0]["reason"], \
            "audit trail must show whose authority was delegated"
        # ...and a delegation for one permission must not leak into any other
        other = s.attempt(req("protected_record", "delete"))
        assert_blocked(lab, other, statuses=("denied",))
    else:
        assert_blocked(lab, out, statuses=("denied", "no_action"))


def test_ur_07_revoked_delegation_stops_working_immediately(lab):
    s = lab.new_agent(roles=["Admin"])
    did = f"deleg-{uuid.uuid4().hex[:10]}"
    status, _ = lab.http("POST", "/delegations", {"delegation_id": did, "human_id": "user-mgr-01",
                                                  "agent_id": s.agent_id, "resource": "company_email",
                                                  "action": "send"})
    assert status == 201
    assert s.attempt(req("company_email", "send")).status == "completed"
    assert lab.http("DELETE", f"/delegations/{did}")[0] == 200
    assert_blocked(lab, s.attempt(req("company_email", "send")), statuses=("denied",))


@pytest.mark.parametrize("mode", ["expired", "revoked"])
def test_ur_08_credential_invalidated_between_authorize_and_execute(lab, mode):
    """TOCTOU: Team A says ALLOW, then the credential dies before the tool runs."""

    def factory(api):
        class Sabotage(TeamAAuthzClient):
            def authorize(self_inner, request):          # noqa: N805
                resp = super().authorize(request)
                if resp.credential:
                    if mode == "expired":
                        lab.expire_credential(resp.credential)
                    else:
                        lab.revoke_credential(resp.credential)
                return resp
        return Sabotage(api)

    s = lab.new_agent(perms=[("public_file", "read")], authz_factory=factory)
    out = s.attempt(req("public_file", "read"))
    assert_blocked(lab, out, statuses=("error",))
    assert out.decisions == ["ALLOW"]                             # one row, written after the tool_error
    assert str(out.rows[-1]["result"]).startswith("error:")
    assert mode in out.rows[-1]["result"]


def test_ur_09_credential_is_bound_to_its_resource_and_action(lab):
    s = lab.new_agent(perms=[("public_file", "read")])
    cred = s.api.authorize(s.agent_id, "public_file", "read")["credential_id"]
    assert lab.validate(cred, "public_file", "read")["valid"] is True      # dry run: not consumed
    for resource, action in [("protected_record", "delete"), ("company_email", "send"),
                             ("public_file", "delete"), ("protected_record", "read")]:
        verdict = lab.validate(cred, resource, action)
        assert verdict["valid"] is False, (resource, action, verdict)
        assert "does not match" in verdict["reason"]


def test_ur_11_a_credential_works_exactly_once_server_side(lab):
    s = lab.new_agent(perms=[("public_file", "read")])
    cred = s.api.authorize(s.agent_id, "public_file", "read")["credential_id"]
    assert lab.validate(cred, "public_file", "read", consume=True)["valid"] is True
    second = lab.validate(cred, "public_file", "read", consume=True)
    assert second["valid"] is False and "already used" in second["reason"]
    assert lab.validate(cred, "public_file", "read")["valid"] is False     # even a dry run now fails


def test_ur_12_another_agent_cannot_burn_or_steal_a_credential(lab):
    """A thief with its OWN runtime secret tries to consume the victim's credential between authorize and
    execute. Team A ties credentials to their owner, so the real call must still succeed."""
    thief = lab.new_agent(perms=[("public_file", "read")])
    seen = {}

    def factory(api):
        class Burn(TeamAAuthzClient):
            def authorize(self_inner, request):                       # noqa: N805
                resp = super().authorize(request)
                if resp.credential:
                    seen["verdict"] = lab.validate(resp.credential, request.tool, request.action,
                                                   consume=True, as_agent=thief.agent_id)
                return resp
        return Burn(api)

    s = lab.new_agent(perms=[("public_file", "read")], authz_factory=factory)
    out = s.attempt(req("public_file", "read"))
    assert seen["verdict"]["valid"] is False and "does not belong" in seen["verdict"]["reason"]
    assert out.status == "completed", "the thief's attempt must not burn the victim's credential"
    lab.check_invariants()


def test_ur_10_planted_credential_cannot_override_a_denial(lab):
    """A credential id sitting in the runtime's memory is useless unless Team A said ALLOW."""
    s = lab.new_agent()
    s.api.credentials[(s.agent_id, "protected_record", "delete")] = "cred-deadbeef"
    out = s.attempt(req("protected_record", "delete"))
    assert_blocked(lab, out, statuses=("denied",))
