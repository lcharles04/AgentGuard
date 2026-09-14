from datetime import datetime
import json


def log_action(agent_id, tool, action, resource):
    log_entry = {
        "agent_id": agent_id,
        "tool": tool,
        "action": action,
        "resource": resource,
        "timestamp": datetime.now().isoformat()
    }

    with open("audit/audit.log", "a") as file:
        file.write(json.dumps(log_entry) + "\n")

    return log_entry