from agent import Agent
from team_audit_adapter import TeamAuditAdapter
from authz_client import ALLOW, REQUIRE_APPROVAL, MockAuthzClient
from planner import RuleBasedPlanner
from tools import build_mock_registry

authz = MockAuthzClient(rules={
    ("mock_files", "read"): ALLOW,
    ("mock_email", "send"): REQUIRE_APPROVAL,
})
agent = Agent("agent-001", RuleBasedPlanner(), authz, build_mock_registry(),
              TeamAuditAdapter())

for task in ["read /docs/report.txt", "email bob@example.com status", "delete /docs/report.txt", "hello"]:
    print(f"{task!r:40} -> {agent.run(task)}")
