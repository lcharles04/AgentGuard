
import os
import json
import random
import getpass
import secrets

from dotenv import load_dotenv
from google import genai
from google.genai import types
from pathlib import Path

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
from tools import build_catalog_demo_registry


load_dotenv(Path(__file__).resolve().parents[2] / ".env")

print("Starting Gemini...")

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise RuntimeError("GEMINI_API_KEY is missing from the environment.")

client = genai.Client(
    api_key=api_key,
    http_options=types.HttpOptions(
        timeout=60000,
        retry_options=types.HttpRetryOptions(
            attempts=3,
            initial_delay=1,
            max_delay=8,
            exp_base=2,
            jitter=1,
            http_status_codes=[408, 500, 502, 503, 504],
        ),
    ),
)


# Existing agents in Team A.
# These are existing IDs, so this file does not register duplicate agents.

AGENTS = {
    "ResearchAgent": {
        "id": "agent-94867970",
        "description": "Reads files and performs research tasks.",
    },
    "EmailAgent": {
        "id": "agent-280fc6c2",
        "description": "Works with company email and contacts.",
    },
    "RecordsAgent": {
        "id": "agent-d6456cfa",
        "description": "Works with protected records and archives.",
    },
}


# Resources and actions Gemini can use to generate requests.
# These are request-generation options, NOT permission assignments.

AGENT_RESOURCES_AND_ACTIONS = {
    "ResearchAgent": {
        "documents": ["read", "search", "delete"],
        "public_file": ["read", "delete"],
        "reports": ["create", "read", "delete"],
        "research_notes": ["create", "read", "delete"],
    },

    "EmailAgent": {
        "company_email": ["send", "read", "delete"],
        "contacts": ["read", "create", "delete"],
        "email_drafts": ["create", "read", "send", "delete"],
        "email_history": ["read", "delete"],
    },

    "RecordsAgent": {
        "protected_record": ["read", "update", "delete", "create"],
        "records_archive": ["create", "read", "delete", "update"],
    },
}
REQUEST_HISTORY_FILE = Path(__file__).resolve().parent / "gemini_request_history.json"


def load_request_history(agent_name):
    if not REQUEST_HISTORY_FILE.exists():
        return []

    try:
        history = json.loads(REQUEST_HISTORY_FILE.read_text(encoding="utf-8"))
        return history.get(agent_name, [])
    except (json.JSONDecodeError, OSError):
        return []


def save_request_history(agent_name, request):
    try:
        history = {}

        if REQUEST_HISTORY_FILE.exists():
            history = json.loads(
                REQUEST_HISTORY_FILE.read_text(encoding="utf-8")
            )

        agent_history = history.get(agent_name, [])
        agent_history.append({
            "resource": request["resource"],
            "action": request["action"],
        })

        history[agent_name] = agent_history[-5:]

        REQUEST_HISTORY_FILE.write_text(
            json.dumps(history, indent=2),
            encoding="utf-8",
        )

    except (json.JSONDecodeError, OSError) as error:
        print(f"Could not save request history: {error}")

def make_random_request(agent_options):
    """
    Python fallback.
    Generates a request from the same resource/action options
    used by Gemini, only when Gemini cannot generate a request.
    """

    resource = random.choice(list(agent_options.keys()))
    action = random.choice(agent_options[resource])

    return {
        "resource": resource,
        "action": action,
        "context": {},
    }


def generate_gemini_request(agent_name, agent_id):
    agent_options = AGENT_RESOURCES_AND_ACTIONS[agent_name]

    recent_requests = load_request_history(agent_name)

    for attempt in range(4):

        prompt = f"""Generate one AgentGuard authorization request.

Agent: {agent_name}

Available resource/action pairs:
{json.dumps(agent_options)}

Recently generated requests:
{json.dumps(recent_requests)}

Choose one valid resource/action combination.

IMPORTANT:
- Avoid all recently generated combinations.
- Explore different resources and actions.
- Vary your selections instead of repeatedly choosing the same resource.
- Generate a different combination whenever possible.
- Do not invent resources or actions.
- Set context to an empty JSON object.
- Generate a request only, not an authorization decision.

Return JSON with exactly these keys:
resource, action, context.
"""

        try:
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=1.0,
                    max_output_tokens=100,
                ),
            )

            if not response.text:
                raise ValueError("Gemini returned an empty response.")

            data = json.loads(response.text.strip())

            if not isinstance(data, dict):
                raise ValueError("Invalid JSON object.")

            if set(data) != {"resource", "action", "context"}:
                raise ValueError("Unexpected response fields.")

            resource = data["resource"]
            action = data["action"]

            if resource not in agent_options:
                raise ValueError("Unknown resource.")

            if action not in agent_options[resource]:
                raise ValueError("Unsupported action.")

            if not isinstance(data["context"], dict):
                raise ValueError("Invalid context.")

            previous = any(
                item["resource"] == resource
                and item["action"] == action
                for item in recent_requests
            )

            if previous:
                print(
                    f"Gemini repeated {resource}:{action}. "
                    "Requesting another combination..."
                )
                continue

            save_request_history(agent_name, data)

            print("\nRequest generated by Gemini:")
            print(json.dumps(data, indent=2))

            return data

        except Exception as error:
            print(f"Gemini generation attempt {attempt + 1} failed: {error}")

    # If Gemini keeps repeating or fails, use a different combination.
    alternatives = [
        (resource, action)
        for resource, actions in agent_options.items()
        for action in actions
        if not any(
            item["resource"] == resource and item["action"] == action
            for item in recent_requests
        )
    ]

    if not alternatives:
        raise RuntimeError(
            "No new resource/action combinations are available."
        )

    resource, action = random.choice(alternatives)

    data = {
        "resource": resource,
        "action": action,
        "context": {},
    }

    save_request_history(agent_name, data)

    print("\nGemini could not produce a new combination.")
    print("Using a Python diversity fallback:")
    print(json.dumps(data, indent=2))

    return data


def ask_human(req, approval_id):
    target = req.params.get("path") or req.params.get("to") or ""

    answer = input(
        f"\nHUMAN APPROVAL {approval_id}: allow "
        f"{req.agent_id} to {req.tool}.{req.action} "
        f"{target}? (y/n) "
    )

    if answer.strip().lower() != "y":
        return False

    entered_secret = getpass.getpass("Administrator secret: ")
    expected_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not expected_secret or not secrets.compare_digest(
        entered_secret, expected_secret
    ):
        print("Administrator authentication failed.")
        return False

    return True


def main():
    print("\nConnecting to Team A...")

    admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not admin_secret:
        raise RuntimeError(
            "AGENTGUARD_ADMIN_SECRET is missing from the environment."
        )

    api = TeamAApi("http://127.0.0.1:8000")

    setup_runtime_resources(api)

    # Let the user select an existing agent.
    agent_names = list(AGENTS.keys())

    print("\nSelect an agent:")

    for index, name in enumerate(agent_names, start=1):
        print(f"{index}. {name}")

    while True:
        selection = input("\nEnter your choice (1-3): ").strip()

        if selection in ["1", "2", "3"]:
            agent_name = agent_names[int(selection) - 1]
            break

        print("Invalid selection. Please enter 1, 2, or 3.")

    agent_id = AGENTS[agent_name]["id"]

    print(f"\nSelected agent: {agent_name} ({agent_id})")

    # Generate the request using Gemini.
    # Python is used only if Gemini cannot generate the request.
    request_data = generate_gemini_request(agent_name, agent_id)

    request_data["agent_id"] = agent_id

    task = json.dumps({
        "resource": request_data["resource"],
        "action": request_data["action"],
        "params": {"path": "demo.txt"},
        "context": request_data["context"],
    })

    audit = TeamAuditAdapter(decisions=api)

    worker = Agent(
        agent_id,
        RuleBasedPlanner(),
        TeamAAuthzClient(api),
        CredentialCheckedTools(
            build_catalog_demo_registry(),
            api,
            agent_id,
        ),
        audit,
        TeamAApprovalHandler(api, ask_human, audit),
    )

    print("\nSending request through Team B runtime to Team A...")
    print("Team A will make the authorization decision.")

    result = worker.run(task)

    print("\nRuntime result:")
    print(f"Status: {result.status}")
    print(f"Detail: {result.detail}")

    print("\nAudit trail saved to:")
    print("TeamB/database/agentguard.db")

    print("\nView the audit trail with:")
    print("python TeamB\\audit\\view_audit.py")


if __name__ == "__main__":
    main()
