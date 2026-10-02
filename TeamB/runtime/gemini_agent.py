import os
from google import genai

from agent import Agent
from planner import RuleBasedPlanner
from team_a_client import (
    TeamAApi,
    TeamAAuthzClient,
    TeamAApprovalHandler,
    CredentialCheckedTools,
    setup_runtime_resources,
)
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry


print("Starting Gemini...")

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

prompt = """
You are an AI agent operating in AgentGuard.

Generate ONE simple task.

The task must be exactly:

read /docs/report.txt

Return ONLY the task text.
Do not explain anything.
"""

print("Asking Gemini to generate the task...")

try:
    response = client.models.generate_content(
        model="gemini-3.5-flash",
        contents=prompt
    )

    task = response.text.strip()

    print("Gemini generated task:")
    print(task)

except Exception:
    print("Gemini temporarily unavailable.")
    print("Using the same task for the demo.")

    task = "read /docs/report.txt"

    print("Demo task:")
    print(task)


print("\nConnecting Gemini task to Team B runtime...")

api = TeamAApi("http://127.0.0.1:8000")

setup_runtime_resources(api)

agent_id = api.register_agent(
    "GeminiResearchAgent",
    "Gemini AgentGuard demo agent"
)

api.assign_permission(
    agent_id,
    "mock_files",
    "read"
)


def ask_human(req, approval_id):
    target = req.params.get("path") or req.params.get("to") or ""

    answer = input(
        f"\nHUMAN APPROVAL {approval_id}: "
        f"allow {req.agent_id} to "
        f"{req.tool}.{req.action} {target}? (y/n) "
    )

    return answer.strip().lower().startswith("y")


audit = TeamAuditAdapter(decisions=api)

worker = Agent(
    agent_id,
    RuleBasedPlanner(),
    TeamAAuthzClient(api),
    CredentialCheckedTools(
        build_mock_registry(),
        api,
        agent_id
    ),
    audit,
    TeamAApprovalHandler(
        api,
        ask_human,
        audit
    )
)

print("\nRunning task through Team B runtime...")

result = worker.run(task)

print("\nRuntime result:")
print(f"Status: {result.status}")
print(f"Detail: {result.detail}")

print("\nAudit trail saved to:")
print("TeamB/database/agentguard.db")

print("\nView the audit trail with:")
print("python TeamB\\audit\\view_audit.py")