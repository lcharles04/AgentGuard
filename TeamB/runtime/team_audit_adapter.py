"""Writes runtime events to the official Team B audit trail."""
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
        initialize_database()
        self.decisions = decisions
        self._authz = {}

    def _details(self, key):
        if self.decisions is None:
            return {}
        return self.decisions.lookup(*key) or {}

    def append(self, **event):
        name = event.get("event")
        agent_id = event["agent_id"]
        request_id = event.get("request_id") or "N/A"

        if name == "task_received":
            return None

        if name == "no_action":
            return audit_log.log_action(
                agent_id,
                request_id=request_id,
                action="none",
                resource=event.get("task", "N/A"),
                decision="NO_ACTION",
                reason="planner chose no tool",
                result="nothing executed",
            )

        tool, act = event["tool"], event["action"]
        key = (request_id, agent_id, tool, act)
        details_key = (agent_id, tool, act)
        permission = f"{tool}:{act}"
        resource = event.get("resource") or "N/A"

        if name == "authz_decision":
            d = self._details(details_key)
            info = {
                "risk": d.get("risk", "N/A"),
                "decision": event["decision"],
                "reason": d.get("reason") or event.get("reason", ""),
                "authorization_timestamp": d.get("authorized_at") or _now(),
                "approval": d.get("approval", "N/A"),
            }
            self._authz[key] = info

            # Direct ALLOW is recorded only after execution.
            if event["decision"] == "ALLOW":
                return None

            # DENY and REQUIRE_APPROVAL are recorded immediately.
            return audit_log.log_action(
                agent_id,
                request_id=request_id,
                action=permission,
                resource=resource,
                result=_AUTHZ_RESULT.get(event["decision"], "blocked"),
                **info,
            )
        if name == "approval_decision":
            info = self._authz.get(key, {})
            approved = event["approved"]

            if approved:
                return None

            self._authz.pop(key, None)
            final_info = {
                **info,
                "approval": self._details(details_key).get(
                    "approval", "denied by human"
                ),
            }
            return audit_log.log_action(
                agent_id,
                request_id=request_id,
                action=permission,
                resource=resource,
                result="blocked: human denied approval",
                **final_info,
            )

        if name in ("tool_executed", "tool_error"):
            info = self._authz.pop(key, {})
            result = (
                str(event.get("result", ""))
                if name == "tool_executed"
                else f"error: {event.get('error', '')}"
            )
            final_info = {
                **info,
                "approval": self._details(details_key).get("approval", "N/A"),
            }

            return audit_log.log_action(
                agent_id,
                request_id=request_id,
                action=permission,
                resource=resource,
                result=result,
                execution_timestamp=_now(),
                **final_info,
            )

        return None