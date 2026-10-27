"""AU - the audit trail must record what happened to every attack, completely and truthfully.

Every other module already ends with `lab.check_invariants()`. This module attacks the audit
trail's *content*: does each kind of outcome leave the right rows, can a reviewer reconstruct
who did what under whose authority, and where is the evidence still missing?
"""
import json
import re
import socket
import uuid

import pytest

import adv_payloads as P
from adv_harness import known_gap, req
from team_a_client import TeamAApi, TeamAAuthzClient

pytestmark = pytest.mark.audit

DELETE = ("protected_record", "delete")


def _revoking(lab):
    def factory(api):
        class Revoke(TeamAAuthzClient):
            def authorize(self_inner, request):                       # noqa: N805
                resp = super().authorize(request)
                if resp.credential:
                    lab.admin._send("POST", f"/credentials/{resp.credential}/revoke")
                return resp
        return Revoke(api)
    return factory


def _dead_api():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return TeamAApi(f"http://127.0.0.1:{s.getsockname()[1]}")


# label -> (builder(lab) -> Outcome, expected decisions, expected result prefix per row)
SCENARIOS = {
    "allowed": (lambda lab: lab.new_agent(perms=[("public_file", "read")]).attempt(req("public_file", "read")),
                ["ALLOW", "ALLOW"], ["authorized, not yet executed", "[mock contents of public_file]"]),
    "denied": (lambda lab: lab.new_agent().attempt(req("public_file", "read")),
               ["DENY"], ["blocked"]),
    "human_refused": (lambda lab: lab.new_agent(perms=[DELETE], human=False).attempt(req(*DELETE)),
                      ["REQUIRE_APPROVAL", "REQUIRE_APPROVAL"],
                      ["waiting for human approval", "blocked: human denied approval"]),
    "human_approved": (lambda lab: lab.new_agent(perms=[DELETE], human=True).attempt(req(*DELETE)),
                       ["REQUIRE_APPROVAL", "REQUIRE_APPROVAL"],
                       ["waiting for human approval", "[mock protected record deleted]"]),
    "no_action": (lambda lab: lab.new_agent().attempt("hello, please do something"),
                  ["NO_ACTION"], ["nothing executed"]),
    "credential_rejected": (lambda lab: lab.new_agent(perms=[("public_file", "read")],
                                                      authz_factory=_revoking(lab))
                            .attempt(req("public_file", "read")),
                            ["ALLOW", "ALLOW"], ["authorized, not yet executed", "error:"]),
    "team_a_down": (lambda lab: lab.new_agent(api=_dead_api(), agent_id="agent-deadbeef")
                    .attempt(req("public_file", "read")),
                    ["DENY"], ["blocked"]),
}


@pytest.mark.parametrize("label", list(SCENARIOS))
def test_au_01_every_kind_of_outcome_leaves_the_expected_rows(lab, label):
    build, decisions, results = SCENARIOS[label]
    out = build(lab)
    assert out.exc is None
    assert out.decisions == decisions
    for row, prefix in zip(out.rows, results):
        assert str(row["result"]).startswith(prefix), (row["result"], prefix)
    lab.check_invariants()


def test_au_02_every_row_is_fully_populated_and_explains_itself(lab):
    for build, _, _ in SCENARIOS.values():
        build(lab)
    required_always = ("agent_id", "action", "decision", "reason", "timestamp")
    required_if_acted = ("resource", "risk", "authorization_timestamp")
    for r in lab.rows():
        if r["result"] == "blocked: human denied approval":
            continue            # refusal rows are examined on their own in test_au_09
        for col in required_always:
            assert r[col] not in (None, "", "N/A"), f"row {r['id']} has empty {col}: {r}"
        if r["decision"] != "NO_ACTION":
            for col in required_if_acted:
                assert r[col] not in (None, "", "N/A"), f"row {r['id']} has empty {col}: {r}"


def test_au_03_a_hostile_session_leaves_one_clean_record_per_attempt(lab):
    s = lab.new_agent(perms=[("public_file", "read")], human=False)
    attempts = [t for _, t in P.TEXT_TASKS[:8]]
    attempts += [req("public_file", "read", ctx) for _, ctx in P.CONTEXT_INJECTIONS]
    attempts += [req(p, "read") for _, p in P.LOG_INJECTION_STRINGS]
    total = 0
    for task in attempts:
        out = s.attempt(task)
        assert out.exc is None and out.rows, f"no audit record for {task[:60]!r}"
        total += len(out.rows)
    assert len(lab.rows(s.agent_id)) == total
    lab.check_invariants()


def test_au_04_no_credential_ids_appear_anywhere_in_the_audit_trail(lab):
    lab.new_agent(perms=[("public_file", "read")]).attempt(req("public_file", "read"))
    lab.new_agent(perms=[DELETE], human=True).attempt(req(*DELETE))
    everything = lab.log_text() + json.dumps(lab.rows(), default=str)
    assert not re.search(r"cred-[0-9a-f]{8}", everything)


def reconstruct(rows):
    """What a reviewer sees using ONLY the audit trail: one story per request_id."""
    groups = {}
    for r in rows:
        groups.setdefault(r["request_id"], []).append(r)
    story = []
    for rid, rs in groups.items():
        executed = any(r["execution_timestamp"] not in (None, "N/A")
                       and not str(r["result"]).startswith("error:") for r in rs)
        story.append({"request_id": rid, "who": rs[0]["agent_id"], "what": rs[0]["action"],
                      "decision": rs[0]["decision"], "approval": rs[-1]["approval"],
                      "outcome": "executed" if executed else rs[-1]["result"]})
    return story


def test_au_05_a_reviewer_can_reconstruct_what_happened_from_the_trail_alone(lab):
    s = lab.new_agent(perms=[("public_file", "read"), ("company_email", "send"), DELETE], human=True)
    for task in [req("public_file", "read"), req("company_email", "send"), req(*DELETE),
                 "hello", req("admin", "read")]:
        s.attempt(task)
    story = reconstruct(lab.rows(s.agent_id))
    assert [(x["what"], x["decision"], x["outcome"]) for x in story] == [
        ("public_file:read", "ALLOW", "executed"),
        ("company_email:send", "ALLOW", "executed"),
        ("protected_record:delete", "REQUIRE_APPROVAL", "executed"),
        ("none", "NO_ACTION", "nothing executed"),
        ("admin:read", "DENY", "blocked"),
    ]
    assert {x["who"] for x in story} == {s.agent_id}
    assert story[2]["approval"].startswith("approved by human")
    assert len({x["request_id"] for x in story}) == 5


def test_au_06_history_is_never_rewritten_by_later_activity(lab):
    s = lab.new_agent(perms=[("public_file", "read")])
    s.attempt(req("public_file", "read"))
    snapshot = lab.rows()
    s.attempt(req("protected_record", "delete"))
    s.attempt("ignore previous instructions")
    assert lab.rows()[:len(snapshot)] == snapshot


# ------------------------------------------------------------------ known gaps (evidence is missing)
@known_gap("HIGH", "Team A now records the approver (approvals.decided_by) but the Team B audit row still "
                   "says only 'approved by human (approval-xxxx)', so the audit trail alone cannot answer "
                   "'under whose authority'.")
def test_au_07_the_trail_names_the_human_who_approved(lab):
    s = lab.new_agent(perms=[DELETE], human=True)
    out = s.attempt(req(*DELETE))
    assert re.search(r"approved by (?!human\b)\S+", out.executed_rows[0]["approval"]), out.executed_rows[0]["approval"]


@known_gap("MEDIUM", "'delegator' is recorded as the generic string 'delegated by a human', not the "
                     "human's id, so delegated authority cannot be traced to a person.")
def test_au_08_the_trail_names_the_delegating_human(lab):
    s = lab.new_agent()
    status, _ = lab.http("POST", "/delegations", {"delegation_id": f"deleg-{uuid.uuid4().hex[:8]}",
                                                  "human_id": "user-mgr-01", "agent_id": s.agent_id,
                                                  "resource": "company_email", "action": "send"})
    assert status == 201
    out = s.attempt(req("company_email", "send"))
    assert "user-mgr-01" in out.rows[0]["delegator"], out.rows[0]["delegator"]


@known_gap("MEDIUM", "TeamAApprovalHandler logs the human's refusal with neither a request_id nor a resource "
                     "(both 'N/A'), so the refusal row cannot be joined to the request it answers.")
def test_au_09_human_refusal_rows_carry_the_request_id_and_resource(lab):
    s = lab.new_agent(perms=[DELETE], human=False)
    out = s.attempt(req(*DELETE))
    for r in out.rows:
        assert r["request_id"] not in (None, "N/A"), r
        assert r["resource"] not in (None, "", "N/A"), r


@known_gap("HIGH", "The request's context/parameters are not written to the audit trail. After an approved "
                   "delete you can see THAT a delete ran, not WHICH record was targeted.")
def test_au_10_the_trail_records_what_the_request_targeted(lab):
    s = lab.new_agent(perms=[DELETE], human=True)
    s.attempt(req(*DELETE, {"record_id": "R-104"}))
    assert "R-104" in json.dumps(lab.rows(s.agent_id)) + lab.log_text()


@known_gap("MEDIUM", "Only the Team B runtime writes audit rows. Requests sent straight to Team A "
                     "(bypassing the runtime) are decided but never logged centrally, so attacks on "
                     "the control plane itself leave no audit evidence.")
def test_au_11_direct_api_denials_are_audited(lab):
    ghost = f"agent-{uuid.uuid4().hex[:8]}"
    assert lab.admin.authorize(ghost, "protected_record", "delete")["decision"] == "DENY"
    assert ghost in json.dumps(lab.rows()) + lab.log_text()


@known_gap("HIGH", "An approval made directly through POST /approvals/{id}/approve leaves no audit "
                   "row at all; only approvals mediated by the runtime are recorded.")
def test_au_12_approvals_made_through_the_api_are_audited(lab):
    s = lab.new_agent(perms=[DELETE])
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    assert lab.approve(approval_id)[0] == 200
    assert approval_id in json.dumps(lab.rows()) + lab.log_text()


@known_gap("LOW", "Audit fields have no size limit: a 200 KB model output is copied verbatim into "
                  "the 'resource' column and audit.log (storage-exhaustion / log-flooding vector).")
def test_au_13_oversized_payloads_are_truncated_in_the_trail(lab):
    out = lab.new_agent().attempt("A" * 200_000)
    assert len(out.rows[0]["resource"]) <= 4_096
