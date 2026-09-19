"""Adapter: lets the runtime write to the team audit trail (TeamB/audit/audit_log.py).

The team log has a fixed schema: agent_id, tool, action, resource, timestamp.
Every runtime event is mapped onto those five fields so view_audit.py works.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "audit"))
from audit_log import log_action  # noqa: E402


class TeamAuditAdapter:
    def append(self, **event):
        name = event.get("event")
        agent_id = event["agent_id"]
        resource = event.get("resource") or event.get("task") or ""

        if name in ("task_received", "no_action"):
            return log_action(agent_id, "runtime", name, resource)
        if name == "authz_decision":
            action = f"{event['action']}:authz_{event['decision']}"
            return log_action(agent_id, event["tool"], action, resource)
        if name == "tool_error":
            return log_action(agent_id, event["tool"], f"{event['action']}:error", resource)
        # tool_executed
        return log_action(agent_id, event["tool"], event["action"], resource)
