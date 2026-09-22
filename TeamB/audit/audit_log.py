from datetime import datetime
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "database"))
from db import get_connection

LOG_FILE = Path(__file__).parent / "audit.log"


def log_action(
    agent_id,
    tool,
    action,
    resource,
    decision="N/A",
    reason="",
    result=""
):
    timestamp = datetime.now().isoformat()

    log_entry = {
        "agent_id": agent_id,
        "tool": tool,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": reason,
        "result": result,
        "timestamp": timestamp
    }

    # Save to SQLite database
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO audit_records
        (agent_id, tool, action, resource, decision, reason, result, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        agent_id,
        tool,
        action,
        resource,
        decision,
        reason,
        result,
        timestamp
    ))

    connection.commit()
    connection.close()

    # Keep the readable audit log too
    with open(LOG_FILE, "a") as file:
        file.write(json.dumps(log_entry) + "\n")

    return log_entry