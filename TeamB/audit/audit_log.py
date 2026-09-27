from datetime import datetime
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "database"))
from db import get_connection

LOG_FILE = Path(__file__).parent / "audit.log"


def log_action(
    agent_id,
    delegator="N/A",
    tool="N/A",
    action="N/A",
    resource="N/A",
    risk="N/A",
    decision="N/A",
    reason="",
    approval="N/A",
    result="",
    authorization_timestamp="N/A",
    execution_timestamp="N/A"
):
    timestamp = datetime.now().isoformat()

    log_entry = {
        "agent_id": agent_id,
        "delegator": delegator,
        "tool": tool,
        "action": action,
        "resource": resource,
        "risk": risk,
        "decision": decision,
        "reason": reason,
        "approval": approval,
        "result": result,
        "timestamp": timestamp,
        "authorization_timestamp": authorization_timestamp,
        "execution_timestamp": execution_timestamp
    }

    # Save to SQLite database
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO audit_records
        (
            agent_id,
            delegator,
            tool,
            action,
            resource,
            risk,
            decision,
            reason,
            approval,
            result,
            timestamp,
            authorization_timestamp,
            execution_timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        agent_id,
        delegator,
        tool,
        action,
        resource,
        risk,
        decision,
        reason,
        approval,
        result,
        timestamp,
        authorization_timestamp,
        execution_timestamp
    ))

    connection.commit()
    connection.close()

    # Keep the readable audit log too
    with open(LOG_FILE, "a") as file:
        file.write(json.dumps(log_entry) + "\n")

    return log_entry