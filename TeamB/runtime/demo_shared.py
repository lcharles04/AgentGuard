"""Runtime + Shared API authz + team audit trail. Start the API first:
    cd Shared/API && python3 -m uvicorn api:app --port 8000
"""
from agent import Agent
from planner import RuleBasedPlanner
from shared_api_authz import SharedApiAuthzClient
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry

agent = Agent("agent-001", RuleBasedPlanner(), SharedApiAuthzClient(),
              build_mock_registry(), TeamAuditAdapter())

for task in ["read /docs/report.txt", "email bob@example.com status", "delete /docs/report.txt", "hello"]:
    print(f"{task!r:40} -> {agent.run(task)}")
