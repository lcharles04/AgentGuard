import json
from urllib.request import Request, urlopen

def request_authorization(agent_id: str, action: str, resource: str, context: dict = None):
    url = "http://127.0.0.1:8000/authorize"
    payload = {
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "context": context or {}
    }

    req = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urlopen(req) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception as e:
        return {"error": str(e)}

if __name__ == "__main__":
    # Example test call:
    response = request_authorization(
        agent_id="agent-12345678",
        action="read",
        resource="database",
        context={"env": "production"}
    )
    print(response)
