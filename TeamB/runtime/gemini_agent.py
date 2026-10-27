import os
import json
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

KNOWN_AGENT_IDS = [
    "agent-94867970",
    "agent-280fc6c2",
    "agent-d6456cfa",
    "agent-b60bb1cf",
    "agent-3e8408a7",
    "agent-2db0d000",
    "agent-ed89baf1",
    "agent-a36ef56e",
    "agent-a8c69895",
    "agent-639df004",
    "agent-61896b0e",
    "agent-720e94ec",
]

ALLOWED_PAIRS = {
    ("public_file", "read"),
    ("company_email", "send"),
    ("protected_record", "delete"),
}

prompt = """
You are generating one authorization request for AgentGuard.

Choose ONE agent ID from this list:
- agent-94867970
- agent-280fc6c2
- agent-d6456cfa
- agent-b60bb1cf
- agent-3e8408a7
- agent-2db0d000
- agent-ed89baf1
- agent-a36ef56e
- agent-a8c69895
- agent-639df004
- agent-61896b0e
- agent-720e94ec

Choose exactly one supported resource/action pair:
- public_file: read
- company_email: send
- protected_record: delete

Include a context object. Use {} if no extra context is needed.

Return ONLY valid JSON in this format:
{
  "agent_id": "agent-94867970",
  "resource": "public_file",
  "action": "read",
  "params": {
    "path": "research_test.txt"
  }
}

Do not include explanations or Markdown.
"""

print("Asking Gemini to generate the authorization request...")

try:
    response = client.models.generate_content(
    response = client.models.generate_content(
        model="gemini-3.8-flash",
        contents=prompt,
    )
    )

    if not response.text:
        raise ValueError("Gemini returned an empty response.")

    request_data = json.loads(response.text.strip())

    if not isinstance(request_data, dict):
        raise ValueError("Request must be a JSON object.")

    required_fields = {
        "agent_id",
        "resource",
        "action",
        "context",
    }

    if not required_fields.issubset(request_data):
        raise ValueError("Generated request is missing required fields.")

    if request_data["agent_id"] not in KNOWN_AGENT_IDS:
        raise ValueError("Gemini generated an unknown agent ID.")

    if not isinstance(request_data["resource"], str):
        raise ValueError("Resource must be a string.")

    if not isinstance(request_data["action"], str):
        raise ValueError("Action must be a string.")

    if (
        request_data["resource"],
        request_data["action"],
    ) not in ALLOWED_PAIRS:
        raise ValueError(
            "Gemini generated an unsupported resource/action pair."
        )

    if not isinstance(request_data["context"], dict):
        raise ValueError("Context must be a JSON object.")

    print("Gemini generated request:")
    print(json.dumps(request_data, indent=2))

except Exception as error:
    print("Gemini request generation failed:", type(error).__name__, str(error))
    print("Using a demo request.")

    request_data = {
        "agent_id": "agent-94867970",
        "resource": "public_file",
        "action": "read",
        "context": {},
    }

    print(json.dumps(request_data, indent=2))


print("\nConnecting Gemini to Team B runtime...")

api = TeamAApi("http://127.0.0.1:8000")

setup_runtime_resources(api)

# Demo identity only. Team A still checks registration and permissions.
agent_id = request_data["agent_id"]

# Send the requested resource, action, and context to the runtime planner.
task = json.dumps({
    "resource": request_data["resource"],
    "action": request_data["action"],
    "context": request_data["context"],
})


def ask_human(req, approval_id):
    target = (
        req.params.get("path")
        or req.params.get("to")
        or ""
    )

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
        agent_id,
    ),
    audit,
    TeamAApprovalHandler(
        api,
        ask_human,
        audit,
    ),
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
