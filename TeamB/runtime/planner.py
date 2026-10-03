"""Converts an authorization request into a runtime tool call."""
import json
from dataclasses import dataclass
from typing import Optional, Protocol


@dataclass(frozen=True)
class ToolCall:
    tool: str
    action: str
    params: dict


class Planner(Protocol):
    def decide(self, task: str) -> Optional[ToolCall]: ...


class RuleBasedPlanner:
    def decide(self, task: str) -> Optional[ToolCall]:

        try:
            request = json.loads(task)

            agent_id = request.get("agent_id")
            resource = request.get("resource")
            action = request.get("action")

            if not agent_id or not resource or not action:
                return None

            return ToolCall(
                resource,
                action,
                {
                    "agent_id": agent_id,
                    "resource": resource,
                    "action": action,
                    "context": request.get("context", {})
                }
            )

        except (json.JSONDecodeError, TypeError):
            return None