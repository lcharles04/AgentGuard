
"""Agent runtime: task in -> plan -> authorize -> execute -> audit."""

import uuid
from dataclasses import dataclass
from typing import Callable, Optional

from authz_client import ALLOW, DENY, REQUIRE_APPROVAL, AuthzClient, AuthzRequest


@dataclass
class RunResult:
    status: str  # completed | denied | pending_approval | no_action | error
    detail: str


def _resource(params):
    return str(params.get("resource") or params.get("path") or params.get("to") or "")


def _new_request_id():
    return f"REQ-{uuid.uuid4().hex[:8]}"


class Agent:
    def __init__(
        self,
        agent_id,
        planner,
        authz: AuthzClient,
        tools,
        audit,
        approval_handler: Optional[Callable[[AuthzRequest], bool]] = None
    ):
        self.agent_id = agent_id
        self.planner = planner
        self.authz = authz
        self.tools = tools
        self.audit = audit
        self.approval_handler = approval_handler

    def run(self, task: str) -> RunResult:
        call = self.planner.decide(task)

        # Generate one ID for this request, after planning.
        request_id = _new_request_id()

        self.audit.append(
            request_id=request_id,
            agent_id=self.agent_id,
            event="task_received",
            task=task
        )

        if call is None:
            self.audit.append(
                request_id=request_id,
                agent_id=self.agent_id,
                event="no_action",
                task=task
            )
            return RunResult("no_action", "planner chose no tool")

        # Reject unsupported actions before requesting authorization.
        registry = self.tools.tools

        if not registry.supports(call.tool, call.action):
            reason = (
                f"unsupported resource action: "
                f"{call.tool}:{call.action}"
            )

            self.audit.append(
                request_id=request_id,
                agent_id=self.agent_id,
                event="authz_decision",
                tool=call.tool,
                action=call.action,
                resource=_resource(call.params),
                decision=DENY,
                reason=reason
            )

            return RunResult("denied", reason)
        # The trusted runtime supplies the agent identity.
        # The AI agent cannot choose or change this identity.
        req = AuthzRequest(
            self.agent_id,
            call.tool,
            call.action,
            call.params,
	    request_id=request_id
        )

        resp = self.authz.authorize(req)

        self.audit.append(
            request_id=request_id,
            agent_id=self.agent_id,
            event="authz_decision",
            tool=call.tool,
            action=call.action,
            resource=_resource(call.params),
            decision=resp.decision,
            reason=resp.reason
        )

        if resp.decision == REQUIRE_APPROVAL:
            approved = (
                self.approval_handler(req)
                if self.approval_handler
                else False
            )

            if not approved:
                return RunResult(
                    "pending_approval",
                    "blocked until approved"
                )

        elif resp.decision != ALLOW:
            return RunResult("denied", resp.reason)

        try:
            result = self.tools.execute(
                call.tool,
                call.action,
                call.params
            )

        except Exception as e:  # noqa: BLE001
            self.audit.append(
                request_id=request_id,
                agent_id=self.agent_id,
                event="tool_error",
                tool=call.tool,
                action=call.action,
                resource=_resource(call.params),
                error=str(e)
            )
            return RunResult("error", str(e))

        self.audit.append(
            request_id=request_id,
            agent_id=self.agent_id,
            event="tool_executed",
            tool=call.tool,
            action=call.action,
            resource=_resource(call.params),
            result=result
        )

        return RunResult("completed", result)