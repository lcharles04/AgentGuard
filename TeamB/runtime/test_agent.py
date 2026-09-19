import json
from agent import Agent
from audit import AuditLog
from authz_client import ALLOW, REQUIRE_APPROVAL, MockAuthzClient
from planner import RuleBasedPlanner
from tools import build_mock_registry


def make(tmp_path, approval=None):
    authz = MockAuthzClient({("mock_files", "read"): ALLOW, ("mock_email", "send"): REQUIRE_APPROVAL})
    log = tmp_path / "a.jsonl"
    return Agent("agent-001", RuleBasedPlanner(), authz, build_mock_registry(), AuditLog(str(log)), approval), log


def events(log):
    return [json.loads(l) for l in log.read_text().splitlines()]


def test_allowed_call_executes_and_logs(tmp_path):
    a, log = make(tmp_path)
    assert a.run("read /x.txt").status == "completed"
    done = [e for e in events(log) if e["event"] == "tool_executed"][0]
    assert done["agent_id"] == "agent-001" and done["tool"] == "mock_files"
    assert done["action"] == "read" and done["ts"]


def test_default_deny_does_not_execute(tmp_path):
    a, log = make(tmp_path)
    assert a.run("delete /x.txt").status == "denied"
    assert not any(e["event"] == "tool_executed" for e in events(log))


def test_approval_blocks_until_granted(tmp_path):
    a, _ = make(tmp_path)
    assert a.run("email a@b.com hi").status == "pending_approval"
    a2, _ = make(tmp_path, approval=lambda req: True)
    assert a2.run("email a@b.com hi").status == "completed"


def test_no_tool_chosen(tmp_path):
    a, _ = make(tmp_path)
    assert a.run("hello").status == "no_action"
