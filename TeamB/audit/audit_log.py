
from datetime import datetime
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "database"))
from db import get_connection

LOG_FILE = Path(__file__).parent / "audit.log"


def log_action(
    agent_id,
    request_id="N/A",
    delegator="N/A",
    action="N/A",
    resource="N/A",
    risk="N/A",
    decision="N/A",
    reason="",
    approval="N/A",
    result="",
    authorization_timestamp="N/A",
    execution_timestamp="N/A",
    policy_engine="N/A"
):
    timestamp = datetime.now().isoformat()

    log_entry = {
        "request_id": request_id,
        "agent_id": agent_id,
        "delegator": delegator,
        "action": action,
        "resource": resource,
        "risk": risk,
        "decision": decision,
        "reason": reason,
        "approval": approval,
        "result": result,
        "timestamp": timestamp,
        "authorization_timestamp": authorization_timestamp,
        "execution_timestamp": execution_timestamp,
        "policy_engine": policy_engine
    }

    # Save to SQLite database
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO audit_records
        (
            request_id,
            agent_id,
            delegator,
            action,
            resource,
            risk,
            decision,
            reason,
            approval,
            result,
            timestamp,
            authorization_timestamp,
            execution_timestamp,
            policy_engine
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        request_id,
        agent_id,
        delegator,
        action,
        resource,
        risk,
        decision,
        reason,
        approval,
        result,
        timestamp,
        authorization_timestamp,
        execution_timestamp,
        policy_engine
    ))

    connection.commit()
    connection.close()

    # Keep the readable audit log too
    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(log_entry) + "\n")

    return log_entry