"""Integration tests: runtime -> Team A's real API -> official audit trail.

Needs: pip3 install -r TeamA/requirements.txt pytest
Run from TeamB/runtime: python3 -m pytest -q test_team_a.py
Uses temporary databases, so it never touches the real ones.
"""
import os
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
uvicorn = pytest.importorskip("uvicorn")

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

import team_audit_adapter  # noqa: E402,F401  (puts TeamB/audit and TeamB/database on sys.path)
import audit_log  # noqa: E402
import db as teamb_db  # noqa: E402
from agent import Agent  # noqa: E402
from authz_client import AuthzRequest  # noqa: E402
from planner import RuleBasedPlanner  # noqa: E402
from team_a_client import (CredentialCheckedTools, TeamAApi, TeamAApprovalHandler,  # noqa: E402
                           TeamAAuthzClient, setup_runtime_resources)
from team_audit_adapter import TeamAuditAdapter  # noqa: E402
from tools import build_mock_registry  # noqa: E402


@pytest.fixture(scope="session")
def base_url(tmp_path_factory):
    # Team A's database path is relative ("./agentguard.db"), so run it in a temp folder.
    old = os.getcwd()
    os.chdir(tmp_path_factory.mktemp("team_a"))
    from TeamA.app.main import app

    # Grant the registered test approver the mock resource scope.
    # This is isolated to the integration test process.
    from TeamA.app.routes.permissions import human_permissions
    # Grant only the mock delete permission to the test approver.
    human_permissions.setdefault("user-mgr-01", [])
    if "mock_files:delete" not in human_permissions["user-mgr-01"]:
        human_permissions["user-mgr-01"].append("mock_files:delete")

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}"
    setup_runtime_resources(TeamAApi(url))
    yield url
    server.should_exit = True
    os.chdir(old)


@pytest.fixture
def records(tmp_path, monkeypatch):
    """Points the official audit trail at a temp database; returns a reader."""
    monkeypatch.setattr(teamb_db, "DB_FILE", tmp_path / "teamb.db")
    monkeypatch.setattr(audit_log, "LOG_FILE", tmp_path / "audit.log")

    def read():
        conn = sqlite3.connect(tmp_path / "teamb.db")
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_records ORDER BY id")]
        conn.close()
        return rows
    return read


def make(base_url, perms=(), human=lambda req, aid: False):
    api = TeamAApi(base_url)
    admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")
    if not admin_secret:
        raise RuntimeError("AGENTGUARD_ADMIN_SECRET is not configured")

    agent_id = api.register_agent(
        "test-agent",
        admin_secret=admin_secret
    )
    
    # Assign the minimum RBAC role required by this test.
    actions = {action.lower() for _, action in perms}

    if "delete" in actions:
        role = "Admin"
    elif actions.intersection({"update", "create", "send"}):
        role = "Modify"
    else:
        role = "Read-only"

    api.assign_roles(
        agent_id,
        [role],
        admin_secret=admin_secret
    )
    for tool, action in perms:
        api.assign_permission(
            agent_id, tool, action,
            admin_secret=admin_secret
        )
    audit = TeamAuditAdapter(decisions=api)
    agent = Agent(agent_id, RuleBasedPlanner(), TeamAAuthzClient(api),
                  CredentialCheckedTools(build_mock_registry(), api, agent_id),
                  audit, TeamAApprovalHandler(api, human, audit))
    return agent, api


def test_low_risk_allowed_runs_and_full_record_is_written(base_url, records):
    agent, _ = make(base_url, [("mock_files", "read")])
    assert agent.run('{"resource":"mock_files","action":"read","params":{"path":"/docs/a.txt"}}').status == "completed"

    rows = records()
    assert len(rows) == 1

    done = rows[0]
    assert done["agent_id"] == agent.agent_id
    assert done["action"] == "mock_files:read"
    assert done["resource"] == "/docs/a.txt"
    assert done["decision"] == "ALLOW"
    assert done["risk"] == "LOW"
    assert done["approval"] == "not required"
    assert done["result"] == "[mock contents of /docs/a.txt]"
    assert done["request_id"] != "N/A"
    assert done["authorization_timestamp"] != "N/A"
    assert done["execution_timestamp"] != "N/A"
    assert done["authorization_timestamp"] <= done["execution_timestamp"]

def test_no_permission_is_denied_and_never_runs(base_url, records):
    agent, _ = make(base_url)
    assert agent.run('{"resource":"mock_files","action":"read","params":{"path":"/docs/a.txt"}}').status == "denied"
    rows = records()
    assert len(rows) == 1
    assert rows[0]["decision"] == "DENY" and rows[0]["result"] == "blocked"
    assert rows[0]["execution_timestamp"] == "N/A"


def test_unregistered_resource_is_denied(base_url, records):
    api = TeamAApi(base_url)
    agent_id = api.register_agent(
        "x",
        admin_secret=os.environ["AGENTGUARD_ADMIN_SECRET"]
    )
    api.assign_roles(
        agent_id,
        ["Read-only"],
        admin_secret=os.environ["AGENTGUARD_ADMIN_SECRET"]
    )
    r = TeamAAuthzClient(api).authorize(AuthzRequest(agent_id, "not_registered", "read"))
    assert r.decision == "DENY" and "resource does not exist" in r.reason


def test_high_risk_human_says_no(base_url, records):
    agent, api = make(base_url, [("mock_files", "delete")])
    assert agent.run('{"resource":"mock_files","action":"delete","params":{"path":"/docs/a.txt"}}').status == "pending_approval"
    authz, denied = records()
    assert authz["decision"] == "REQUIRE_APPROVAL" and authz["risk"] == "HIGH"
    assert authz["approval"].startswith("pending (approval-")
    assert denied["approval"].startswith("denied by human (approval-")
    assert denied["result"] == "blocked: human denied approval"
    assert api._send("GET", "/approvals/pending") == [] or all(
        p["agent_id"] != agent.agent_id for p in api._send("GET", "/approvals/pending"))


def test_high_risk_runs_after_human_approves(base_url, records):
    agent, _ = make(base_url, [("mock_files", "delete")], human=lambda req, aid: True)
    assert agent.run('{"resource":"mock_files","action":"delete","params":{"path":"/docs/a.txt"}}').status == "completed"
    done = records()[-1]
    assert done["approval"].startswith("approved by human (approval-")
    assert done["result"] == "[mock deleted /docs/a.txt]"


def test_forged_credential_is_rejected(base_url, records):
    agent, api = make(base_url)
    api.credentials[(agent.agent_id, "mock_files", "read")] = "cred-forged"
    with pytest.raises(PermissionError, match="credential not found"):
        agent.tools.execute("mock_files", "read", {"path": "/x"})


def test_credential_is_single_use(base_url, records):
    agent, _ = make(base_url, [("mock_files", "read")])
    agent.authz.authorize(AuthzRequest(agent.agent_id, "mock_files", "read"))
    agent.tools.execute("mock_files", "read", {"path": "/x"})
    with pytest.raises(PermissionError, match="no Team A credential"):
        agent.tools.execute("mock_files", "read", {"path": "/x"})


def test_api_down_fails_closed(records):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    api = TeamAApi(f"http://127.0.0.1:{dead}")
    agent = Agent("agent-x", RuleBasedPlanner(), TeamAAuthzClient(api),
                  CredentialCheckedTools(build_mock_registry(), api, "agent-x"),
                  TeamAuditAdapter(decisions=api))
    r = agent.run('{"resource":"mock_files","action":"read","params":{"path":"/docs/a.txt"}}')
    assert r.status == "denied" and "fail closed" in r.detail
    rows = records()
    assert rows[0]["decision"] == "DENY" and "fail closed" in rows[0]["reason"]

def test_unsupported_action_is_denied_before_execution(base_url, records):
    agent, _ = make(base_url, [("mock_email", "send")])

    result = agent.run(
        '{"resource":"mock_email","action":"send",'
        '"params":{"to":"bob@example.com"}}'
    )

    assert result.status == "denied"
    assert "unsupported resource action" in result.detail

    rows = records()
    assert len(rows) == 1
    assert rows[0]["decision"] == "DENY"
    assert rows[0]["execution_timestamp"] == "N/A"
    assert "unsupported resource action" in rows[0]["reason"]
