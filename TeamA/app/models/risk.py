"""Risk classification for AgentGuard actions - US3.

Classifies an action by how risky it is so the authorization engine
can decide whether to just ALLOW it, DENY it, or kick it up to a
human (REQUIRE_APPROVAL).
"""

from enum import Enum


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# read-only stuff, basically no blast radius
LOW_RISK_ACTIONS = {"read", "get", "list", "view"}

# changes state but isn't destructive/irreversible
MEDIUM_RISK_ACTIONS = {"write", "update", "assign", "send", "create"}

# destructive or hard/impossible to undo
HIGH_RISK_ACTIONS = {"delete", "remove", "revoke", "drop"}

# resources that are sensitive no matter what you're doing to them
SENSITIVE_RESOURCES = {
    "credentials",
    "payments",
    "admin",
    "users",
    "protected_record",
    "records_archive",
}

def classify_risk(
    resource: str,
    action: str,
    context: dict | None = None
) -> RiskLevel:
    """Return the risk level for a given resource/action pair."""
    action = action.lower().strip()
    resource = resource.lower().strip()

    if action in HIGH_RISK_ACTIONS:
        level = RiskLevel.HIGH
    elif action in MEDIUM_RISK_ACTIONS:
        level = RiskLevel.MEDIUM
    elif action in LOW_RISK_ACTIONS:
        level = RiskLevel.LOW
    else:
        # don't recognize this action - play it safe, not LOW
        level = RiskLevel.MEDIUM

    # sensitive resource bumps a LOW up to MEDIUM even for a "read"
    if resource in SENSITIVE_RESOURCES and level == RiskLevel.LOW:
        level = RiskLevel.MEDIUM

        # Only use context verified by trusted server-side code.
    # Do not pass Gemini-generated context into this parameter.
    if context and context.get("verified_unusual_activity") is True:
        level = RiskLevel.HIGH

    return level
