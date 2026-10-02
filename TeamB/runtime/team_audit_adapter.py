"""Writes runtime events to the official Team B audit trail.

Target: TeamB/audit/audit_log.py -> log_action() -> audit_records table
(TeamB/database/agentguard.db), plus the readable TeamB/audit/audit.log.

Rows written:
  - one row when Team A decides (decision, risk, reason, authorization_timestamp)
  - one row when a human denies an approval
  - one complete row when the tool runs or fails (adds result and execution_timestamp)
  - one row when the planner picks no tool

`decisions` is optional. Pass a TeamAApi so rows include Team A's risk level,
approval status, and delegation. Without it those fields are "N/A".
"""
import sys
from datetime import datetime
from pathlib import Path

_TEAMB = Path(__file__).resolve().parent.parent
for _p in (_TEAMB / "database", _TEAMB / "audit"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import audit_log  # noqa: E402
from db import initialize_database  # noqa: E402

_AUTHZ_RESULT = {
    "ALLOW": "authorized, not yet executed",
    "DENY": "blocked",
    "REQUIRE_APPROVAL": "waiting for human approval",
}


def _now():
    return datetime.now().isoformat()


class TeamAuditAdapter:
    def __init__(self, decisions=None):
        initialize_database()  # creates audit_records if missing; safe to repeat
        self.decisions = decisions
        self._authz = {}  # (agent_id, tool, action) -> fields from the authz row

    def _details(self, key):
        if self.decisions is None:
            return {}
        return self.decisions.lookup(*key) or {}

    def append(self, **event):
        name = event.get("event")
        agent_id = event["agent_id"]

        if name == "task_received":
            return None  # the decision and result rows already describe the task
        if name == "no_action":
            return audit_log.log_action(
                agent_id, action="none", resource=event.get("task", "N/A"),
                decision="NO_ACTION", reason="planner chose no tool",
                result="nothing executed")

        tool, act = event["tool"], event["action"]
        key = (agent_id, tool, act)
        permission = f"{tool}:{act}"
        resource = event.get("resource") or "N/A"

        if name == "authz_decision":
            d = self._details(key)
            info = {
                "delegator": d.get("delegator", "N/A"),
                "risk": d.get("risk", "N/A"),
                "decision": event["decision"],
                "reason": d.get("reason") or event.get("reason", ""),
                "authorization_timestamp": d.get("authorized_at") or _now(),
            }
            self._authz[key] = info
            return audit_log.log_action(
                agent_id, action=permission, resource=resource,
                approval=d.get("approval", "N/A"),
                result=_AUTHZ_RESULT.get(event["decision"], "blocked"), **info)

        if name == "approval_decision":
            info = self._authz.get(key, {})
            approved = event["approved"]
            if approved:
                return None  # the execution row records the approval
            self._authz.pop(key, None)
            return audit_log.log_action(
                agent_id, action=permission, resource=resource,
                approval=self._details(key).get("approval", "denied by human"),
                result="blocked: human denied approval", **info)

        if name in ("tool_executed", "tool_error"):
            info = self._authz.pop(key, {})
            result = (str(event.get("result", "")) if name == "tool_executed"
                      else f"error: {event.get('error', '')}")
            return audit_log.log_action(
                agent_id, action=permission, resource=resource,
                approval=self._details(key).get("approval", "N/A"),
                result=result, execution_timestamp=_now(), **info)

        return None
