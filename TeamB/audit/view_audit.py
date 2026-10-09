
import json
from pathlib import Path

LOG_FILE = Path(__file__).parent / "audit.log"


with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line in file:
        entry = json.loads(line)

        print("Request ID:", entry.get("request_id", "N/A"))
        print("Agent ID:", entry.get("agent_id", "N/A"))
        print("Delegator:", entry.get("delegator", "N/A"))
        print("Action:", entry.get("action", "N/A"))
        print("Resource:", entry.get("resource", "N/A"))
        print("Risk:", entry.get("risk", "N/A"))
        print("Authorization Decision:", entry.get("decision", "N/A"))
        print("Reason:", entry.get("reason", "N/A"))
        print("Approval:", entry.get("approval", "N/A"))
        print("Execution Result:", entry.get("result", "N/A"))
        print("Timestamp:", entry.get("timestamp", "N/A"))
        print("Authorization Timestamp:", entry.get("authorization_timestamp", "N/A"))
        print("Execution Timestamp:", entry.get("execution_timestamp", "N/A"))
        print("-" * 40)