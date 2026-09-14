import json

with open("audit/audit.log", "r") as file:
    for line in file:
        entry = json.loads(line)

        print("Agent ID:", entry["agent_id"])
        print("Tool:", entry["tool"])
        print("Action:", entry["action"])
        print("Resource:", entry["resource"])
        print("Timestamp:", entry["timestamp"])
        print("-" * 40)