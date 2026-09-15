def authorize(agent_id, action, resource, context):
    return {
        "decision": "Allow",
        "reason": "Mock authorization: agent has permission for this action."
    }