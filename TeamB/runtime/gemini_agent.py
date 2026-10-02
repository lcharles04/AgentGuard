import os
import json
from google import genai
from urllib.request import Request, urlopen

print("Starting Gemini...")

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

prompt = """
You are generating an authorization request for AgentGuard.

Return ONLY valid JSON.

Use this exact agent:
agent_id = agent-94867970

The agent is ResearchAgent.

Generate a request for:
resource = public_file
action = read

The JSON must contain exactly:
agent_id, resource, action, context

Do not change the agent_id, resource, or action.
"""

print("Asking Gemini...")

try:
    response = client.models.generate_content(
        model="gemini-3.5-flash",
        contents=prompt
    )

    request_data = json.loads(response.text)

    print("Gemini generated:")
    print(json.dumps(request_data, indent=2))

except Exception as e:
    print("Gemini is temporarily unavailable.")
    print("Using the same request format for the AgentGuard demo.")

    request_data = {
        "agent_id": "agent-94867970",
        "resource": "public_file",
        "action": "read",
        "context": {}
    }

    print("Demo request:")
    print(json.dumps(request_data, indent=2))


print("Sending request to Team A...")

req = Request(
    "http://127.0.0.1:8000/authorize",
    data=json.dumps(request_data).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST"
)

with urlopen(req, timeout=5) as response:
    result = json.loads(response.read().decode())

print("Team A response:")
print(json.dumps(result, indent=2))