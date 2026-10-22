import os
from dotenv import load_dotenv
load_dotenv()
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
from tools import build_mock_registry, build_real_registry


print("Starting Gemini...")

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

prompt = """
You are an AI agent operating in AgentGuard.

Generate ONE authorization request.

You may choose ONLY:
- resource
- action
- context

You MUST NOT provide or choose an agent_id.
The trusted runtime will provide the authenticated agent identity.

Available resources:
- public_file
- company_email
- protected_record

Available actions:
- read
- send
- delete

Return ONLY this JSON format:

{
  "resource": "public_file",
  "action": "read",
  "params": {
    "path": "research_test.txt"
  }
}

Do not include agent_id.
Do not explain anything.
"""

print("Asking Gemini to generate the authorization request...")

try:
    response = client.models.generate_content(
        model="gemini-3.8-flash",
        contents=prompt
    )

    task = response.text.strip()

    print("Gemini generated request:")
    print(task)

except Exception as e:
    print("Gemini error:", type(e).__name__, str(e))
    print("Gemini temporarily unavailable.")
    print("Using a demo request.")

    task = """
{
  "resource": "public_file",
  "action": "read",
  "params": {
    "path": "research_test.txt"
  }
}
"""

    print("Demo request:")
    print(task)


print("\nConnecting Gemini to Team B runtime...")

api = TeamAApi("http://127.0.0.1:8000")

setup_runtime_resources(api)

# Trusted runtime provides the authenticated agent identity.
agent_id = "agent-94867970"


def ask_human(req, approval_id):
    target = req.params.get("path") or req.params.get("to") or ""

    answer = input(
        f"\nHUMAN APPROVAL {approval_id}: "
        f"allow {req.agent_id} to "
        f"{req.tool}.{req.action} {target}? (y/n) "
    )

    if answer.strip().lower() != "y":
        return False

    import getpass
    import os
    import secrets

    entered_secret = getpass.getpass("Administrator secret: ")
    expected_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not expected_secret or not secrets.compare_digest(
        entered_secret, expected_secret
    ):
        print("Administrator authentication failed.")
        return False

    return True


audit = TeamAuditAdapter(decisions=api)

worker = Agent(
    agent_id,
    RuleBasedPlanner(),
    TeamAAuthzClient(api),
    CredentialCheckedTools(
    build_real_registry(),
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

print("\nSending request through Team B runtime to Team A...")

result = worker.run(task)

print("\nRuntime result:")
print(f"Status: {result.status}")
print(f"Detail: {result.detail}")

print("\nAudit trail saved to:")
print("TeamB/database/agentguard.db")

print("\nView the audit trail with:")
print("python TeamB\\audit\\view_audit.py")