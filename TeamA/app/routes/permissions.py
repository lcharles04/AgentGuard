# Mapping of agent IDs to direct permissions
agent_permissions = {
    "agent-finance-01": ["audit_logs:read"],
    "agent-hr-01": ["employee_records:read"]
}

# Mapping of human IDs to delegatable authority scopes
human_permissions = {
    "user-mgr-01": [
        "payroll_ledger:export",
        "audit_logs:read",
        "reports:generate"
    ],
    "user-dev-01": [
        "code_repo:push",
        "audit_logs:read"
    ]
}
