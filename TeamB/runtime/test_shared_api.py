from shared_api_authz import SharedApiAuthzClient  # adds Shared/API to sys.path
import api_client
from agent import Agent
from audit import AuditLog
from planner import RuleBasedPlanner
from tools import build_mock_registry
from authz_client import AuthzRequest


def reply(monkeypatch, body=None, exc=None):
    seen = {}

    def fake(agent_id, action, resource, context):
        seen.update(agent_id=agent_id, action=action, resource=resource, context=context)
        if exc:
            raise exc
        return body

    monkeypatch.setattr(api_client, "request_authorization", fake)
    return seen


REQ = AuthzRequest("agent-001", "mock_files", "read", {"path": "/x.txt"})


def test_request_is_translated(monkeypatch):
    seen = reply(monkeypatch, {"decision": "Allow", "reason": "ok"})
    SharedApiAuthzClient().authorize(REQ)
    assert seen["agent_id"] == "agent-001" and seen["action"] == "read"
    assert seen["resource"] == "/x.txt" and seen["context"]["tool"] == "mock_files"


def test_decision_strings_normalized(monkeypatch):
    for raw, want in [("Allow", "ALLOW"), ("Deny", "DENY"),
                      ("Require Human Approval", "REQUIRE_APPROVAL"),
                      ("REQUIRE_APPROVAL", "REQUIRE_APPROVAL")]:
        reply(monkeypatch, {"decision": raw})
        assert SharedApiAuthzClient().authorize(REQ).decision == want


def test_fails_closed_when_service_down(monkeypatch):
    reply(monkeypatch, exc=ConnectionRefusedError("down"))
    assert SharedApiAuthzClient().authorize(REQ).decision == "DENY"


def test_fails_closed_on_unknown_decision(monkeypatch):
    reply(monkeypatch, {"decision": "Maybe"})
    assert SharedApiAuthzClient().authorize(REQ).decision == "DENY"


def test_agent_does_not_execute_when_service_down(monkeypatch, tmp_path):
    reply(monkeypatch, exc=ConnectionRefusedError("down"))
    a = Agent("agent-001", RuleBasedPlanner(), SharedApiAuthzClient(),
              build_mock_registry(), AuditLog(str(tmp_path / "a.jsonl")))
    assert a.run("read /x.txt").status == "denied"
