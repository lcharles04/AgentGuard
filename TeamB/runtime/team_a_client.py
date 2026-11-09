"""Connects the Team B runtime to Team A's live API.

Flow:
1. Send authorization requests to Team A.
2. Handle approval requests when required.
3. Validate credentials before executing tools.
4. Fail closed if authorization or validation fails.
"""

import json
import os
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from pathlib import Path
from dotenv import load_dotenv
from authz_client import ALLOW, DENY, REQUIRE_APPROVAL, AuthzRequest, AuthzResponse

load_dotenv(Path(__file__).resolve().parent / ".env")

TIMEOUT = 5
DEFAULT_APPROVER_ID = "user-mgr-01"


class TeamAError(Exception):
    pass


class TeamAApi:
    """HTTP client for Team A's API."""

    def __init__(self, base_url="http://127.0.0.1:8000"):
        self.base_url = base_url.rstrip("/")
        self.credentials = {}
        self.approvals = {}
        self.details = {}
        self.agent_secrets = {}

    def lookup(self, agent_id, tool, action):
        return self.details.get((agent_id, tool, action))

    def _send(self, method, path, body=None, query=None, admin_secret=None):
        url = self.base_url + path

        if query:
            url += "?" + urlencode(query)

        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}

        if admin_secret is not None:
            admin_paths = (
                path == "/agents/"
                or path == "/permissions/assign"
                or (
                    method == "PUT"
                    and path.startswith("/agents/")
                    and path.endswith("/roles")
                )
                or (
                    path.startswith("/approvals/")
                    and path.endswith(("/approve", "/deny"))
                )
            )

            if not admin_paths:
                raise TeamAError(
                    "Administrator credentials are not allowed for this endpoint."
                )

            headers["X-Admin-Secret"] = admin_secret

        if path in ("/authorize", "/credentials/validate"):
            if path == "/authorize":
                agent_id = (
                    body.get("agent_id")
                    if isinstance(body, dict)
                    else None
                )
            else:
                agent_id = query.get("agent_id") if query else None

            agent_secrets = {
                os.getenv("AGENTGUARD_TRUSTED_AGENT_ID"):
                    os.getenv("AGENTGUARD_RUNTIME_SECRET"),
                "agent-280fc6c2":
                    os.getenv("AGENTGUARD_EMAIL_AGENT_SECRET"),
                "agent-d6456cfa":
                    os.getenv("AGENTGUARD_RECORDS_AGENT_SECRET"),
            }

            runtime_secret = self.agent_secrets.get(agent_id)

            if not runtime_secret:
                runtime_secret = agent_secrets.get(agent_id)

            if not runtime_secret:
                raise TeamAError(
                    "Agent authentication secret is missing or agent is unknown."
                )

            headers["X-Runtime-Secret"] = runtime_secret

        req = Request(
            url,
            data=data,
            method=method,
            headers=headers,
        )

        try:
            with urlopen(req, timeout=TIMEOUT) as response:
                return json.loads(response.read().decode())

        except HTTPError as error:
            detail = error.read().decode(errors="replace")
            raise TeamAError(
                f"HTTP {error.code} on {path}: {detail}"
            ) from error

        except (URLError, OSError) as error:
            raise TeamAError(
                f"Team A API unreachable at {self.base_url}: {error}"
            ) from error

    def health(self):
        return self._send("GET", "/health")

    def register_agent(self, name, description="", *, admin_secret):
        response = self._send(
            "POST",
            "/agents/",
            body={
                "name": name,
                "description": description,
            },
            admin_secret=admin_secret,
        )

        agent_id = response["agent_id"]
        runtime_secret = response["runtime_secret"]

        self.agent_secrets[agent_id] = runtime_secret

        return agent_id

    def assign_roles(self, agent_id, roles, *, admin_secret):
        """Assign RBAC roles to a registered agent."""
        return self._send(
            "PUT",
            f"/agents/{agent_id}/roles",
            body={"roles": roles},
            admin_secret=admin_secret,
        )

    def assign_permission(
        self,
        agent_id,
        resource,
        action,
        *,
        admin_secret,
    ):
        return self._send(
            "POST",
            "/permissions/assign",
            {
                "agent_id": agent_id,
                "resource": resource,
                "action": action,
            },
            admin_secret=admin_secret,
        )

    def register_resource(self, name, resource_type="tool"):
        """Registers a resource. Returns False if it already exists."""
        try:
            self._send(
                "POST",
                "/resources",
                {
                    "name": name,
                    "resource_type": resource_type,
                },
            )
            return True

        except TeamAError as error:
            if "already exists" in str(error).lower():
                return False
            raise

    def authorize(self, agent_id, resource, action, context=None):
        return self._send(
            "POST",
            "/authorize",
            {
                "agent_id": agent_id,
                "resource": resource,
                "action": action,
                "context": context or {},
            },
        )

    def approve(
        self,
        approval_id,
        admin_secret,
        approver_id=DEFAULT_APPROVER_ID,
    ):
        return self._send(
            "POST",
            f"/approvals/{quote(approval_id)}/approve",
            query={"approver_id": approver_id},
            admin_secret=admin_secret,
        )

    def deny(
        self,
        approval_id,
        admin_secret,
        approver_id=DEFAULT_APPROVER_ID,
    ):
        return self._send(
            "POST",
            f"/approvals/{quote(approval_id)}/deny",
            query={"approver_id": approver_id},
            admin_secret=admin_secret,
        )

    def validate(
        self,
        credential_id,
        resource,
        action,
        agent_id=None,
    ):
        query = {
            "credential_id": credential_id,
            "resource": resource,
            "action": action,
        }

        if agent_id is not None:
            query["agent_id"] = agent_id

        return self._send(
            "POST",
            "/credentials/validate",
            query=query,
        )


def _ts(iso):
    try:
        return datetime.fromisoformat(iso).timestamp() if iso else None
    except ValueError:
        return None


class TeamAAuthzClient:
    """Authorization client backed by Team A."""

    def __init__(self, api: TeamAApi):
        self.api = api

    def authorize(self, req: AuthzRequest) -> AuthzResponse:
        key = (req.agent_id, req.tool, req.action)

        try:
            result = self.api.authorize(
                req.agent_id,
                req.tool,
                req.action,
                {"params": req.params},
            )

        except TeamAError as error:
            self.api.details[key] = {
                "risk": "UNKNOWN",
                "reason": f"fail closed: {error}",
                "approval": "N/A",
                "authorized_at": datetime.now().isoformat(),
            }
            return AuthzResponse(DENY, f"fail closed: {error}")

        decision = result.get("decision")
        team_a_reason = result.get("reason", "")

        reason = (
            f"{team_a_reason} "
            f"[risk={result.get('risk_level', 'UNKNOWN')}]"
        )

        self.api.details[key] = {
            "risk": result.get("risk_level", "UNKNOWN"),
            "reason": team_a_reason,
            "delegator": (
                "delegated by a human"
                if "delegated" in team_a_reason.lower()
                and decision != DENY
                else "N/A"
            ),
            "approval": (
                f"pending ({result['approval_id']})"
                if decision == REQUIRE_APPROVAL
                and result.get("approval_id")
                else "not required"
            ),
            "authorized_at": datetime.now().isoformat(),
        }

        if decision == ALLOW and result.get("credential_id"):
            credential = result["credential_id"]
            self.api.credentials[key] = credential

            return AuthzResponse(
                ALLOW,
                f"{reason} [credential={credential}]",
                credential=credential,
                expires_at=_ts(result.get("expires_at")),
            )

        if decision == REQUIRE_APPROVAL and result.get("approval_id"):
            self.api.approvals[key] = result["approval_id"]

            return AuthzResponse(
                REQUIRE_APPROVAL,
                f"{reason} [approval={result['approval_id']}]",
            )

        if decision == DENY:
            return AuthzResponse(DENY, reason)

        return AuthzResponse(
            DENY,
            f"fail closed: unexpected response from Team A: {result}",
        )


class TeamAApprovalHandler:
    """Handles human approval decisions through Team A."""

    def __init__(
        self,
        api: TeamAApi,
        ask_human,
        audit=None,
        approver_id=DEFAULT_APPROVER_ID,
    ):
        self.api = api
        self.ask_human = ask_human
        self.audit = audit
        self.approver_id = approver_id

    def _record(self, req, approval_id, approved, text):
        key = (req.agent_id, req.tool, req.action)

        self.api.details.setdefault(key, {})["approval"] = (
            f"{text} ({approval_id})"
        )

        if self.audit is not None:
            target = req.params.get("path") or req.params.get("to") or ""

            self.audit.append(
                agent_id=req.agent_id,
		request_id=req.request_id,
                event="approval_decision",
                tool=req.tool,
                action=req.action,
                resource=str(target),
                approved=approved,
            )

        return approved

    def __call__(self, req: AuthzRequest) -> bool:
        key = (req.agent_id, req.tool, req.action)
        approval_id = self.api.approvals.pop(key, None)

        if approval_id is None:
            return False

        try:
            admin_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

            if not admin_secret:
                return self._record(
                    req,
                    approval_id,
                    False,
                    "administrator credentials unavailable",
                )

            if not self.ask_human(req, approval_id):
                self.api.deny(
                    approval_id,
                    admin_secret,
                    self.approver_id,
                )
                return self._record(
                    req,
                    approval_id,
                    False,
                    "denied by human",
                )

            result = self.api.approve(
                approval_id,
                admin_secret,
                self.approver_id,
            )

        except TeamAError:
            return self._record(
                req,
                approval_id,
                False,
                "approval failed (Team A error)",
            )

        if (
            result.get("status") != "approved"
            or not result.get("credential_id")
        ):
            return self._record(
                req,
                approval_id,
                False,
                "approval failed",
            )

        self.api.credentials[key] = result["credential_id"]

        return self._record(
            req,
            approval_id,
            True,
            "approved by human",
        )

        if (
            result.get("status") != "approved"
            or not result.get("credential_id")
        ):
            return self._record(
                req, approval_id, False, "approval failed"
            )

        self.api.credentials[key] = result["credential_id"]

        return self._record(
            req, approval_id, True, "approved by human"
        )


class CredentialCheckedTools:
    """Validate Team A credentials before executing a tool."""

    def __init__(self, tools, api: TeamAApi, agent_id):
        self.tools = tools
        self.api = api
        self.agent_id = agent_id

    def execute(self, tool, action, params):
        key = (self.agent_id, tool, action)
        credential = self.api.credentials.pop(key, None)

        if credential is None:
            raise PermissionError(
                f"no Team A credential for {tool}:{action}"
            )

        result = self.api.validate(
            credential,
            tool,
            action,
            self.agent_id,
        )

        if not result.get("valid"):
            raise PermissionError(
                f"Team A rejected credential {credential}: "
                f"{result.get('reason')}"
            )

        return self.tools.execute(tool, action, params)


# Resources Team A's lead provided.
RUNTIME_RESOURCES = [
    "documents",
    "public_file",
    "reports",
    "research_notes",
    "company_email",
    "contacts",
    "email_drafts",
    "email_history",
    "protected_record",
    "records_archive",
    "mock_files",
    "mock_email",
]


def setup_runtime_resources(api: TeamAApi):
    """Register the resources used by the runtime."""
    for name in RUNTIME_RESOURCES:
        api.register_resource(name, "resource")
