"""End-to-end demo: Team B runtime -> Team A API -> official audit trail.

1. Start Team A's API from the repo root (AgentGuard folder):
       python3 run.py
2. In a second terminal, from TeamB/runtime:
       python3 demo_team_a.py
3. View the audit trail:
       python3 ../audit/view_audit.py
"""
import os
import sys
import json

from agent import Agent
from planner import RuleBasedPlanner
from team_a_client import (CredentialCheckedTools, TeamAApi, TeamAApprovalHandler,
                           TeamAAuthzClient, TeamAError, setup_runtime_resources)
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry


def ask_in_terminal(req, approval_id):
    target = req.params.get("path") or req.params.get("to") or ""
    answer = input(f"  HUMAN APPROVAL {approval_id}: allow {req.agent_id} to "
                   f"{req.tool}.{req.action} {target}? (y/n) ")
    return answer.strip().lower().startswith("y")


def build_agent(api, agent_id):
    audit = TeamAuditAdapter(decisions=api)
    return Agent(agent_id, RuleBasedPlanner(), TeamAAuthzClient(api),
                 CredentialCheckedTools(build_mock_registry(), api, agent_id),
                 audit, TeamAApprovalHandler(api, ask_in_terminal, audit))


def main():
    api = TeamAApi(os.environ.get("TEAM_A_URL", "http://127.0.0.1:8000"))

    try:
        api.health()
    except TeamAError as e:
        sys.exit(f"{e}\nStart Team A first, from the repo root: python3 run.py")

    admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")
    if not admin_secret:
        sys.exit("AGENTGUARD_ADMIN_SECRET is not configured")

    setup_runtime_resources(api)

    worker = api.register_agent(
        "runtime-demo",
        "Team B runtime demo agent",
        admin_secret=admin_secret,
    )

    for tool, action in [
        ("mock_files", "read"),
        ("company_email", "send"),
        ("mock_files", "delete"),
    ]:
        api.assign_permission(
            worker,
            tool,
            action,
            admin_secret=admin_secret,
        )
    api.assign_roles(
        worker,
        ["Admin"],
        admin_secret=admin_secret,
    )

    stranger = api.register_agent(
        "no-permissions",
        "Agent with no permissions",
        admin_secret=admin_secret,
    )

    print(f"Registered {worker} (read, send, delete) and {stranger} (nothing)\n")

    a = build_agent(api, worker)
    b = build_agent(api, stranger)

    runs = [
        (a, json.dumps({
            "resource": "mock_files",
            "action": "read",
            "params": {"path": "/docs/report.txt"},
        })),
        (a, json.dumps({
            "resource": "company_email",
            "action": "send",
            "params": {"to": "bob@example.com", "body": "status"},
        })),
        (a, json.dumps({
            "resource": "mock_files",
            "action": "delete",
            "params": {"path": "/docs/old.txt"},
        })),
        (b, json.dumps({
            "resource": "mock_files",
            "action": "read",
            "params": {"path": "/docs/report.txt"},
        })),
        (a, "hello"),
    ]
    for agent, task in runs:
        print(f"{agent.agent_id}: {task}")
        r = agent.run(task)
        print(f"  -> {r.status}: {r.detail}\n")

    print("Audit trail saved to audit_records (TeamB/database/agentguard.db)")
    print("View it with: python3 ../audit/view_audit.py")


if __name__ == "__main__":
    main()