import json
from pathlib import Path

LOG_FILE = Path(__file__).parent / "audit.log"


with open(LOG_FILE, "r") as file:
    for line in file:
        entry = json.loads(line)

        print("Agent ID:", entry["agent_id"])
        print("Tool:", entry["tool"])
        print("Action:", entry["action"])
        print("Resource:", entry["resource"])
        print("Decision:", entry["decision"])
        print("Reason:", entry["reason"])
        print("Timestamp:", entry["timestamp"])
        print("-" * 40)