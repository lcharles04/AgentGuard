import json
from urllib.request import Request, urlopen

def run_test():
    base_url = "http://127.0.0.1:8000"

    # 1. Register a new agent
    agent_payload = json.dumps({"name": "Agent 007", "description": "Test Agent"}).encode("utf-8")
    req = Request(f"{base_url}/agents/", data=agent_payload, headers={"Content-Type": "application/json"}, method="POST")

    with urlopen(req) as resp:
        agent = json.loads(resp.read().decode("utf-8"))
        agent_id = agent["agent_id"]
        print(f"1. Registered Agent: {agent_id}")

    # 2. Assign a LOW-risk permission (read)
    perm_payload = json.dumps({"agent_id": agent_id, "resource": "database", "action": "read"}).encode("utf-8")
    req = Request(f"{base_url}/permissions/assign", data=perm_payload, headers={"Content-Type": "application/json"}, method="POST")

    with urlopen(req) as resp:
        perm_res = json.loads(resp.read().decode("utf-8"))
        print(f"2. Permission Assigned: {perm_res}")

    # 3. Test Authorization Contract on a LOW-risk action (US4)
    auth_payload = json.dumps({"agent_id": agent_id, "resource": "database", "action": "read"}).encode("utf-8")
    req = Request(f"{base_url}/authorize", data=auth_payload, headers={"Content-Type": "application/json"}, method="POST")

    with urlopen(req) as resp:
        auth_res = json.loads(resp.read().decode("utf-8"))
        print(f"3. Authorization Result (low-risk read): {auth_res}")

    # 4. Assign a HIGH-risk permission (delete) - US3 risk classification
    perm_payload = json.dumps({"agent_id": agent_id, "resource": "database", "action": "delete"}).encode("utf-8")
    req = Request(f"{base_url}/permissions/assign", data=perm_payload, headers={"Content-Type": "application/json"}, method="POST")

    with urlopen(req) as resp:
        perm_res = json.loads(resp.read().decode("utf-8"))
        print(f"4. Permission Assigned: {perm_res}")

    # 5. Test Authorization Contract on a HIGH-risk action - expect REQUIRE_APPROVAL (US3)
    auth_payload = json.dumps({"agent_id": agent_id, "resource": "database", "action": "delete"}).encode("utf-8")
    req = Request(f"{base_url}/authorize", data=auth_payload, headers={"Content-Type": "application/json"}, method="POST")

    with urlopen(req) as resp:
        auth_res = json.loads(resp.read().decode("utf-8"))
        print(f"5. Authorization Result (high-risk delete): {auth_res}")

if __name__ == "__main__":
    run_test()
