"""The runtime writes to the official audit trail (audit_records) even with the mock authz."""
import sqlite3
import json

import team_audit_adapter  # noqa: F401  (puts TeamB/audit and TeamB/database on sys.path)
import audit_log
import db as teamb_db
from agent import Agent
from authz_client import ALLOW, REQUIRE_APPROVAL, MockAuthzClient
from planner import RuleBasedPlanner
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry

FIELDS = {"id", "agent_id", "delegator", "action", "resource", "risk", "decision", "reason",
          "approval", "result", "timestamp", "authorization_timestamp", "execution_timestamp"}


def run(tmp_path, monkeypatch, task):
    monkeypatch.setattr(teamb_db, "DB_FILE", tmp_path / "teamb.db")
    monkeypatch.setattr(audit_log, "LOG_FILE", tmp_path / "audit.log")
    authz = MockAuthzClient({("mock_files", "read"): ALLOW, ("mock_email", "send"): REQUIRE_APPROVAL})
    Agent("agent-001", RuleBasedPlanner(), authz, build_mock_registry(), TeamAuditAdapter()).run(
    json.dumps({
        "resource": "mock_files",
        "action": "read",
        "params": {"path": "/docs/a.txt"},
    }) if task == "read /docs/a.txt" else task
)
    conn = sqlite3.connect(tmp_path / "teamb.db")
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_records ORDER BY id")]
    conn.close()
    return rows


def test_rows_match_official_schema(tmp_path, monkeypatch):
    for row in run(tmp_path, monkeypatch, "read /docs/a.txt"):
        assert set(row) == FIELDS


def test_executed_row_is_complete(tmp_path, monkeypatch):
    done = run(tmp_path, monkeypatch, "read /docs/a.txt")[-1]
    assert done["agent_id"] == "agent-001" and done["action"] == "mock_files:read"
    assert done["resource"] == "/docs/a.txt" and done["decision"] == "ALLOW"
    assert done["result"] == "[mock contents of /docs/a.txt]"
    assert done["execution_timestamp"] != "N/A"


def test_no_action_is_recorded(tmp_path, monkeypatch):
    rows = run(tmp_path, monkeypatch, "hello")
    assert len(rows) == 1 and rows[0]["decision"] == "NO_ACTION"
