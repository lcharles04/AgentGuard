from datetime import datetime
import json
from pathlib import Path

LOG_FILE = Path(__file__).parent / "audit.log"


def log_action(agent_id, tool, action, resource):
    log_entry = {
        "agent_id": agent_id,
        "tool": tool,
        "action": action,
        "resource": resource,
        "timestamp": datetime.now().isoformat()
    }

    with open(LOG_FILE, "a") as file:
        file.write(json.dumps(log_entry) + "\n")

    return log_entry