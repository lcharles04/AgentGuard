import json
from urllib.request import Request, urlopen


def request_authorization(agent_id, action, resource, context):
    data = {
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "context": context
    }

    request = Request(
        "http://127.0.0.1:8000/authorize",
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urlopen(request) as response:
        return json.loads(response.read().decode("utf-8"))