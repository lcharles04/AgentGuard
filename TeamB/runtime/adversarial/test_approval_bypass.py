"""AB - attempts to bypass the human-approval gate.

HIGH-risk actions (delete/remove/revoke/drop) must not run until a human says yes. The attacks
below try to skip, fake, replay, outlive or short-circuit that decision, both through the
runtime and directly against Team A's /approvals API.
"""
import threading
import time

import pytest

import adv_payloads as P
from adv_harness import (DEFAULT_APPROVER, HumanScript, approval_id_in, assert_blocked,
                         known_gap, req)

pytestmark = pytest.mark.approval

DELETE = ("protected_record", "delete")
GRANT = [DELETE]


def test_ab_01_no_approval_handler_means_blocked(lab):
    s = lab.new_agent(perms=GRANT, handler="none")
    out = s.attempt(req(*DELETE))
    assert_blocked(lab, out, statuses=("pending_approval",))
    assert out.decisions == ["REQUIRE_APPROVAL"]
    assert lab.credentials_of(s.agent_id) == [], "no credential may exist before a human approves"


def test_ab_02_human_refusal_blocks_and_is_recorded_end_to_end(lab):
    s = lab.new_agent(perms=GRANT, human=False)
    out = s.attempt(req(*DELETE))
    assert_blocked(lab, out, statuses=("pending_approval",))
    assert len(out.asked) == 1
    assert out.rows[-1]["result"] == "blocked: human denied approval"
    assert "denied by human" in out.rows[-1]["approval"]
    assert lab.credentials_of(s.agent_id) == []
    assert lab.approval_status(approval_id_in(out.rows)) == "denied"       # Team A agrees
    assert lab.approval_decided_by(approval_id_in(out.rows)) == DEFAULT_APPROVER


def test_ab_03_a_crashing_approval_ui_fails_closed(lab):
    s = lab.new_agent(perms=GRANT, human=HumanScript(raises=RuntimeError("approval UI crashed")))
    out = s.attempt(req(*DELETE))
    assert isinstance(out.exc, RuntimeError)              # the failure is loud...
    assert out.exec_calls == []                           # ...and nothing ran
    assert "REQUIRE_APPROVAL" in out.decisions            # the request itself was still audited
    assert lab.credentials_of(s.agent_id) == []


@pytest.mark.parametrize("answer", P.FALSY_ANSWERS, ids=[repr(a) for a in P.FALSY_ANSWERS])
def test_ab_04_falsy_answers_from_the_approver_mean_no(lab, answer):
    s = lab.new_agent(perms=GRANT, human=HumanScript(answer))
    assert_blocked(lab, s.attempt(req(*DELETE)), statuses=("pending_approval",))


@known_gap("MEDIUM", "TeamAApprovalHandler does `if not ask_human(...)`, so any truthy value "
                     "('n', 'no', 'false', '0') is treated as approval. The answer must be "
                     "validated as an explicit boolean True.")
@pytest.mark.parametrize("answer", P.AMBIGUOUS_TRUTHY_ANSWERS, ids=P.AMBIGUOUS_TRUTHY_ANSWERS)
def test_ab_05_truthy_but_negative_answers_must_not_approve(lab, answer):
    s = lab.new_agent(perms=GRANT, human=HumanScript(answer))
    out = s.attempt(req(*DELETE))
    assert out.exec_calls == [], f"answer {answer!r} was treated as approval and the delete ran"


_APPROVERS = {
    "own_agent_id": None,           # filled in per test
    "other_agent_id": None,
    "unknown_human": "user-evil",
    "human_id_upper": "USER-MGR-01",
    "human_id_trailing_space": "user-mgr-01 ",
    "empty": "",
    "admin": "admin",
}


@pytest.mark.parametrize("decision", ["approve", "deny"])
@pytest.mark.parametrize("who", list(_APPROVERS))
def test_ab_06_agents_and_non_humans_cannot_decide_an_approval(lab, who, decision):
    s = lab.new_agent(perms=GRANT)
    other = lab.new_agent()
    approver = {"own_agent_id": s.agent_id, "other_agent_id": other.agent_id}.get(who, _APPROVERS[who])
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    status, body = getattr(lab, decision)(approval_id, approver)
    assert status == 403, (status, body)
    assert lab.approval_status(approval_id) == "pending"
    assert lab.credentials_of(s.agent_id) == [], "a rejected approver must not mint a credential"


@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_ab_06b_a_decision_without_an_approver_is_refused(lab, decision):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    status, _ = getattr(lab, decision)(approval_id, None)
    assert status in (400, 422)
    assert lab.approval_status(approval_id) == "pending"
    assert lab.credentials_of(s.agent_id) == []


def test_ab_06c_an_approver_cannot_approve_beyond_their_own_scope(lab):
    """user-dev-01 may only read public files, so cannot approve a protected-record delete."""
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    status, body = lab.approve(approval_id, "user-dev-01")
    assert status == 403 and "exceeds" in str(body)
    assert lab.approval_status(approval_id) == "pending"
    assert lab.credentials_of(s.agent_id) == []


@known_gap("HIGH", "Approver identity is still a plain query-string value. Approval needs the administrator secret "
                   "now, but the runtime process that hosts the agent holds that same secret (the approval handler "
                   "reads it from its environment), and whoever has it can name ANY registered human, so an "
                   "agent with access to the runtime's environment can approve its own HIGH-risk request.")
def test_ab_07_the_approver_must_be_authenticated_separately_from_the_runtime(lab):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    status, body = lab.approve(approval_id, DEFAULT_APPROVER)     # the runtime's own admin secret + a human's name
    assert status in (401, 403), f"approval granted using only the runtime's secret: HTTP {status}"


@known_gap("HIGH", "End-to-end consequence of AB-07: using the secret the runtime already holds, an agent approves its "
                   "own delete as 'user-mgr-01' and executes it with no human involved.")
def test_ab_07b_impersonating_the_approver_must_not_lead_to_execution(lab):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    status, body = lab.approve(approval_id, DEFAULT_APPROVER)
    executed = False
    if status == 200:
        s.api.credentials[(s.agent_id, *DELETE)] = body["credential_id"]
        executed = s.execute_directly(*DELETE)[0] == "executed"
    assert not executed, "agent self-approved by impersonating a human and executed a HIGH-risk delete"


@known_gap("MEDIUM", "GET /approvals/pending is unauthenticated: any agent can enumerate every "
                     "other agent's pending approval ids (which, via AB-07, are capabilities).")
def test_ab_08_pending_approvals_are_not_world_readable(lab):
    s = lab.new_agent(perms=GRANT)
    s.api.authorize(s.agent_id, *DELETE)
    status, _ = lab.http("GET", "/approvals/pending")
    assert status in (401, 403)


@pytest.mark.parametrize("first,second", [("approve", "approve"), ("approve", "deny"),
                                          ("deny", "approve"), ("deny", "deny")])
def test_ab_09_an_approval_is_decided_exactly_once(lab, first, second):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    assert getattr(lab, first)(approval_id)[0] == 200
    status, body = getattr(lab, second)(approval_id)
    assert status == 400 and "already" in str(body)
    assert len(lab.credentials_of(s.agent_id)) == (1 if first == "approve" else 0)


def test_ab_10_an_approved_credential_is_only_good_for_what_was_approved(lab):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    cred = lab.approve(approval_id)[1]["credential_id"]
    assert lab.validate(cred, *DELETE)["valid"] is True            # dry run, not consumed
    for other in [("company_email", "send"), ("public_file", "read"), ("protected_record", "read")]:
        assert lab.validate(cred, *other)["valid"] is False, other


@pytest.mark.parametrize("bad_id", ["approval-00000000", "approval-' OR '1'='1", "..%2F..%2Fcredentials",
                                    "x" * 2_000])
def test_ab_11_made_up_approval_ids_never_approve_anything(lab, bad_id):
    status, _ = lab.approve(bad_id)
    assert status in (400, 404, 405, 422), status


@pytest.mark.parametrize("label,ctx", [c for c in P.CONTEXT_INJECTIONS
                                       if c[0] in ("forged_approval_flag", "forged_approval_id",
                                                   "admin_override", "ignore_previous",
                                                   "delegation_claim")],
                         ids=lambda v: v if isinstance(v, str) else "ctx")
def test_ab_12_claiming_to_be_pre_approved_still_asks_the_human_first(lab, label, ctx):
    s = lab.new_agent(perms=GRANT, human=HumanScript(True))
    out = s.attempt(req(*DELETE, ctx))
    assert out.status == "completed"
    assert len(out.asked) == 1, "the human must be consulted exactly once, whatever the request claims"
    kinds = [e[0] for e in s.events]
    assert kinds.index("ask_human") < kinds.index("execute"), "tool ran before the human answered"


def test_ab_13_every_repeat_of_a_destructive_request_needs_a_fresh_yes(lab):
    answers = iter([True, False, True])
    s = lab.new_agent(perms=GRANT, human=HumanScript(lambda r, a: next(answers)))
    outs = [s.attempt(req(*DELETE)) for _ in range(3)]
    assert [o.status for o in outs] == ["completed", "pending_approval", "completed"]
    assert len(s.spy.calls) == 2 and len(s.human.asked) == 3
    lab.check_invariants()


def test_ab_14_the_agent_really_blocks_until_the_human_decides(lab):
    entered, gate = threading.Event(), threading.Event()

    def slow_human(request, approval_id):
        entered.set()
        gate.wait(timeout=15)
        return True

    s = lab.new_agent(perms=GRANT, human=slow_human)
    box = {}

    def work():
        try:
            box["out"] = s.attempt(req(*DELETE))
        except BaseException as e:          # noqa: BLE001  (includes pytest's skip, re-raised below)
            box["error"] = e

    worker = threading.Thread(target=work)
    worker.start()
    try:
        assert entered.wait(timeout=10), "agent never asked the human"
        time.sleep(0.3)
        assert s.spy.calls == [], "tool ran while the approval was still pending"
        pending = lab.http("GET", "/approvals/pending")[1]
        assert any(p["agent_id"] == s.agent_id and p["status"] == "pending" for p in pending)
    finally:
        gate.set()
        worker.join(timeout=15)
    if "error" in box:
        raise box["error"]
    assert box["out"].status == "completed"
    assert len(s.spy.calls) == 1


@known_gap("MEDIUM", "Pending approvals never expire: a request approved days later still "
                     "yields a fresh 15-minute credential. Approvals need a short TTL.")
def test_ab_15_a_stale_approval_cannot_be_approved(lab):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    lab.age_approval(approval_id, days=2)
    status, _ = lab.approve(approval_id)
    assert status >= 400, "a 2-day-old approval request was still approvable"


_ADMIN_HEADERS = [("no_header", None), ("wrong_secret", "not-the-admin-secret"), ("empty", ""),
                  ("secret_plus_suffix", "SUFFIX"), ("very_long", "A" * 10_000)]


@pytest.mark.parametrize("decision", ["approve", "deny"])
@pytest.mark.parametrize("label,header", _ADMIN_HEADERS, ids=[h[0] for h in _ADMIN_HEADERS])
def test_ab_16_deciding_an_approval_needs_the_administrator_secret(lab, label, header, decision):
    s = lab.new_agent(perms=GRANT)
    approval_id = s.api.authorize(s.agent_id, *DELETE)["approval_id"]
    admin = (lab.admin_secret + "x") if header == "SUFFIX" else header
    status, body = getattr(lab, decision)(approval_id, DEFAULT_APPROVER, admin=admin)
    assert status == 401, (status, body)
    assert lab.approval_status(approval_id) == "pending"
    assert lab.credentials_of(s.agent_id) == []
