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

            resource = request.get("resource")
            action = request.get("action")

            if not resource or not action:
                return None

            return ToolCall(
                resource,
                action,
                {
                    "resource": resource,
                    "action": action,
                    "context": request.get("context", {})
                }
            )

        except (json.JSONDecodeError, TypeError):
            return None