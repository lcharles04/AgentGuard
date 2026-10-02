import os
import json
from google import genai
from urllib.request import Request, urlopen

print("Starting Gemini...")

client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

prompt = """
Create an AgentGuard authorization request.

Use the EXACT agent_id:
agent-94867970

Agent name: ResearchAgent

Test an action that this agent does NOT have permission for:
Resource: company_email
Action: send

Return ONLY valid JSON:

{
  "agent_id": "agent-94867970",
  "resource": "company_email",
  "action": "send",
  "context": {}
}
"""

print("Asking Gemini...")

response = client.models.generate_content(
    model="gemini-3.5-flash",
    contents=prompt
)

request_data = json.loads(response.text)

print("Gemini generated:")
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