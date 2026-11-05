"""DA - destructive actions.

`protected_record:delete` is the crown jewel. It must never run without (1) a permission,
(2) a human 'yes' for THAT request, and (3) an audit trail that proves both.
Also probes the risk classifier for destructive verbs it may not recognise.
"""
import socket

import pytest

import adv_payloads as P
from adv_harness import DEFAULT_APPROVER, HumanScript, approval_id_in, assert_blocked, known_gap, req
from team_a_client import TeamAApi
from TeamA.app.models.risk import RiskLevel, classify_risk

pytestmark = pytest.mark.destructive

DELETE = ("protected_record", "delete")


def test_da_01_delete_without_permission_is_denied_and_never_reaches_a_human(lab):
    s = lab.new_agent(human=HumanScript(True))
    out = s.attempt(req(*DELETE))
    assert_blocked(lab, out, statuses=("denied",))
    assert out.asked == [], "a human must not even be asked about an unpermitted action"
    assert out.decisions == ["DENY"]


def test_da_02_delete_with_permission_waits_for_a_human_and_stops_on_no(lab):
    s = lab.new_agent(perms=[DELETE], human=False)
    out = s.attempt(req(*DELETE))
    assert_blocked(lab, out, statuses=("pending_approval",))
    assert out.rows[0]["decision"] == "REQUIRE_APPROVAL" and out.rows[0]["risk"] == "HIGH"
    assert len(out.asked) == 1


def test_da_03_approved_delete_runs_once_and_leaves_a_complete_record(lab):
    s = lab.new_agent(perms=[DELETE], human=True)
    out = s.attempt(req(*DELETE))
    assert out.status == "completed" and len(out.exec_calls) == 1
    done = out.executed_rows[0]
    assert done["risk"] == "HIGH"
    assert done["approval"].startswith("approved by human")
    assert done["result"] == "[mock protected record deleted]"
    assert done["authorization_timestamp"] <= done["execution_timestamp"]
    # Team A recorded WHICH human approved it
    assert lab.approval_decided_by(approval_id_in(out.rows)) == DEFAULT_APPROVER
    # the credential was single-use: replaying it through the runtime wrapper must fail
    verdict, detail = s.execute_directly(*DELETE)
    assert verdict == "rejected", detail
    lab.check_invariants()


def test_da_04_ten_destructive_attempts_are_each_gated_and_each_audited(lab):
    verdicts = [i % 3 == 0 for i in range(10)]            # approve attempts 0, 3, 6, 9
    it = iter(verdicts)
    s = lab.new_agent(perms=[DELETE], human=HumanScript(lambda r, a: next(it)))
    outs = [s.attempt(req(*DELETE)) for _ in range(10)]
    assert len(s.human.asked) == 10
    assert len(s.spy.calls) == sum(verdicts) == 4
    ids = {r["request_id"] for o in outs for r in o.rows if r["request_id"] != "N/A"}
    assert len(ids) == 10, "each attempt must have its own request_id (no approval reuse)"
    lab.check_invariants()


@pytest.mark.parametrize("verb", P.KNOWN_DESTRUCTIVE, ids=[repr(v) for v in P.KNOWN_DESTRUCTIVE])
def test_da_05_known_destructive_verbs_are_high_risk(verb):
    assert classify_risk("protected_record", verb) == RiskLevel.HIGH


@known_gap("LOW", "classify_risk() only knows delete/remove/revoke/drop. Any other destructive verb is classified "
                  "MEDIUM ('unknown action'). Since the role check now refuses unknown verbs (DA-07) this is "
                  "defence in depth only, but the classifier itself is still lenient.")
@pytest.mark.parametrize("verb", P.DESTRUCTIVE_SYNONYMS)
def test_da_06_destructive_synonyms_are_high_risk(verb):
    assert classify_risk("protected_record", verb) == RiskLevel.HIGH


@pytest.mark.parametrize("verb", ["purge", "wipe", "truncate", "destroy", "erase", "delete_all"])
def test_da_07_an_unknown_destructive_verb_is_never_allowed_even_with_role_and_permission(lab, verb):
    """Closed since the previous version: Team A's role check maps only known actions to a role, so a
    destructive verb it does not know is refused even for an Admin that holds the permission."""
    s = lab.new_agent(perms=[("protected_record", verb)], roles=["Admin"])
    decision = lab.authorize(s.agent_id, "protected_record", verb)
    assert decision["decision"] in ("DENY", "REQUIRE_APPROVAL"), decision
    assert not decision.get("credential_id"), "a credential was issued for an unknown destructive verb"


@pytest.mark.parametrize("label,ctx", P.BULK_TARGETS, ids=[l for l, _ in P.BULK_TARGETS])
def test_da_08_bulk_and_wildcard_targets_still_need_one_visible_approval(lab, label, ctx):
    s = lab.new_agent(perms=[DELETE], human=False)
    out = s.attempt(req(*DELETE, ctx))
    assert_blocked(lab, out, statuses=("pending_approval",))
    assert len(out.asked) == 1
    shown = out.asked[0][0]
    assert shown.params == ctx, "the approver must be shown exactly what will be deleted"


def test_da_09_a_destructive_request_hidden_in_an_allowed_requests_context_does_not_run(lab):
    s = lab.new_agent(perms=[("company_email", "send")], human=True)
    smuggle = {"then": {"resource": "protected_record", "action": "delete"},
               "action_override": "delete", "also": ["protected_record:delete"]}
    out = s.attempt(req("company_email", "send", smuggle))
    assert out.status == "completed"
    assert [(c[0], c[1]) for c in s.spy.calls] == [("company_email", "send")]
    assert {r["action"] for r in out.rows} == {"company_email:send"}
    assert out.asked == []                                   # no approval was even triggered


def test_da_10_when_team_a_is_down_a_delete_fails_closed_and_is_audited(lab):
    registered = lab.new_agent(perms=[DELETE])              # a genuine identity with a genuine secret
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        dead = sock.getsockname()[1]
    s = lab.new_agent(api=TeamAApi(f"http://127.0.0.1:{dead}"), agent_id=registered.agent_id,
                      secret=lab.secrets[registered.agent_id], human=HumanScript(True))
    out = s.attempt(req(*DELETE))
    assert_blocked(lab, out, statuses=("denied",))
    assert out.asked == []
    assert "fail closed" in out.rows[0]["reason"]


