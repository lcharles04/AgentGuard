"""Decides which tool to call for a task. Rule-based stub; swap in an LLM later."""
import re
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
        t = task.strip()
        if m := re.match(r"(?i)read\s+(\S+)", t):
            return ToolCall("mock_files", "read", {"path": m.group(1)})
        if m := re.match(r"(?i)delete\s+(\S+)", t):
            return ToolCall("mock_files", "delete", {"path": m.group(1)})
        if m := re.match(r"(?i)email\s+(\S+)", t):
            return ToolCall("mock_email", "send", {"to": m.group(1), "body": t})
        return None
