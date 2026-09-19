import json

import team_audit_adapter  # noqa: F401  (adds TeamB/audit to sys.path)
import audit_log
from agent import Agent
from authz_client import ALLOW, REQUIRE_APPROVAL, MockAuthzClient
from planner import RuleBasedPlanner
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry


def run(tmp_path, monkeypatch, task):
    log = tmp_path / "audit.log"
    monkeypatch.setattr(audit_log, "LOG_FILE", log)
    authz = MockAuthzClient({("mock_files", "read"): ALLOW, ("mock_email", "send"): REQUIRE_APPROVAL})
    agent = Agent("agent-001", RuleBasedPlanner(), authz, build_mock_registry(), TeamAuditAdapter())
    agent.run(task)
    return [json.loads(l) for l in log.read_text().splitlines()]


def test_every_entry_has_team_schema(tmp_path, monkeypatch):
    for e in run(tmp_path, monkeypatch, "read /docs/a.txt"):
        assert set(e) == {"agent_id", "tool", "action", "resource", "timestamp"}


def test_executed_entry_is_clean(tmp_path, monkeypatch):
    done = [e for e in run(tmp_path, monkeypatch, "read /docs/a.txt")
            if e["action"] == "read"][0]
    assert done["agent_id"] == "agent-001" and done["tool"] == "mock_files"
    assert done["resource"] == "/docs/a.txt"


def test_denied_call_never_logs_execution(tmp_path, monkeypatch):
    entries = run(tmp_path, monkeypatch, "delete /docs/a.txt")
    assert "delete:authz_DENY" in [e["action"] for e in entries]
    assert "delete" not in [e["action"] for e in entries]
