"""Connects the Team B runtime to Team A's live API (TeamA/app/main.py).

Flow for every tool call:
  1. POST /authorize            -> ALLOW (credential), DENY, or REQUIRE_APPROVAL (approval_id)
  2. REQUIRE_APPROVAL           -> a human decides -> POST /approvals/{id}/approve or /deny
  3. Right before the tool runs -> POST /credentials/validate
Each credential is used once. Any network or HTTP error fails closed (DENY).

Resource naming: the runtime's tool name is sent as Team A's "resource".
So a permission looks like "mock_files:read", and Team A must have a resource
named "mock_files" registered (POST /resources). setup_runtime_resources() does that.
"""
import json
import os
from dotenv import load_dotenv

load_dotenv()
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from authz_client import ALLOW, DENY, REQUIRE_APPROVAL, AuthzRequest, AuthzResponse

TIMEOUT = 5

# the registered human (in Team A's human_permissions) who answers approval prompts
DEFAULT_APPROVER_ID = "user-mgr-01"


class TeamAError(Exception):
    pass


class TeamAApi:
    """Thin HTTP wrapper around Team A's endpoints. Standard library only."""

    def __init__(self, base_url="http://127.0.0.1:8000"):
        self.base_url = base_url.rstrip("/")
        self.credentials = {}  # (agent_id, tool, action) -> credential_id
        self.approvals = {}    # (agent_id, tool, action) -> approval_id
        self.details = {}      # (agent_id, tool, action) -> fields for the audit trail
        self.agent_secrets = {}

    def lookup(self, agent_id, tool, action):
        """Team A's latest decision details, read by TeamAuditAdapter."""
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
            agent_id = (body.get("agent_id") if isinstance(body, dict) else None) if path == "/authorize" else (query.get("agent_id") if query else None)

            agent_secrets = {
                os.getenv("AGENTGUARD_TRUSTED_AGENT_ID"): os.getenv("AGENTGUARD_RUNTIME_SECRET"),
                "agent-280fc6c2": os.getenv("AGENTGUARD_EMAIL_AGENT_SECRET"),
                "agent-d6456cfa": os.getenv("AGENTGUARD_RECORDS_AGENT_SECRET"),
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
            headers=headers
        )

        try:
            with urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode())
        except HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise TeamAError(f"HTTP {e.code} on {path}: {detail}") from e
        except (URLError, OSError) as e:
            raise TeamAError(
                f"Team A API unreachable at {self.base_url}: {e}"
            ) from e



    def health(self):
        return self._send("GET", "/health")

    
    
    def register_agent(self, name, description="", *, admin_secret):
        response = self._send(
            "POST",
            "/agents/",
            body={
                "name": name,
                "description": description
            },
            admin_secret=admin_secret
        )

        agent_id = response["agent_id"]
        runtime_secret = response["runtime_secret"]

        # Store the runtime secret in memory.
        self.agent_secrets[agent_id] = runtime_secret

        return agent_id



    def assign_roles(self, agent_id, roles, *, admin_secret):
        """Assign RBAC roles to a registered agent."""
        response = self._send(
            "PUT",
            f"/agents/{agent_id}/roles",
            body={"roles": roles},
            admin_secret=admin_secret
        )

        return response


    def assign_permission(self, agent_id, resource, action, *, admin_secret):
        return self._send(
            "POST",
            "/permissions/assign",
            {"agent_id": agent_id, "resource": resource, "action": action},
            admin_secret=admin_secret
        )

    def register_resource(self, name, resource_type="tool"):
        """Registers a resource. Returns False if it already exists."""
        try:
            self._send("POST", "/resources", {"name": name, "resource_type": resource_type})
            return True
        except TeamAError as e:
            if "already exists" in str(e):
                return False
            raise

    def authorize(self, agent_id, resource, action, context=None):
        return self._send("POST", "/authorize", {"agent_id": agent_id, "resource": resource,
                                                 "action": action, "context": context or {}})

    def approve(self, approval_id, admin_secret, approver_id=DEFAULT_APPROVER_ID):
        return self._send(
            "POST",
            f"/approvals/{quote(approval_id)}/approve",
            query={"approver_id": approver_id},
            admin_secret=admin_secret,
        )

    def deny(self, approval_id, admin_secret, approver_id=DEFAULT_APPROVER_ID):
        return self._send(
            "POST",
            f"/approvals/{quote(approval_id)}/deny",
            query={"approver_id": approver_id},
            admin_secret=admin_secret,
        )

    def validate(self, credential_id, resource, action, agent_id):
        return self._send(
            "POST",
            "/credentials/validate",
            query={
                "credential_id": credential_id,
                "resource": resource,
                "action": action,
                "agent_id": agent_id,
            },
        )
    def validate(self, credential_id, resource, action, agent_id=None):
        query = {"credential_id": credential_id, "resource": resource, "action": action}
        if agent_id is not None:
            query["agent_id"] = agent_id  # Team A rejects a credential issued to someone else
        return self._send("POST", "/credentials/validate", query=query)



def _ts(iso):
    try:
        return datetime.fromisoformat(iso).timestamp() if iso else None
    except ValueError:
        return None


class TeamAAuthzClient:
    """Drop-in replacement for MockAuthzClient. agent.py does not change."""

    def __init__(self, api: TeamAApi):
        self.api = api

    def authorize(self, req: AuthzRequest) -> AuthzResponse:
        key = (req.agent_id, req.tool, req.action)
        try:
            r = self.api.authorize(req.agent_id, req.tool, req.action, {"params": req.params})
        except TeamAError as e:
            self.api.details[key] = {"risk": "UNKNOWN", "reason": f"fail closed: {e}",
                                     "approval": "N/A",
                                     "authorized_at": datetime.now().isoformat()}
            return AuthzResponse(DENY, f"fail closed: {e}")

        decision = r.get("decision")
        team_a_reason = r.get("reason", "")
        reason = f"{team_a_reason} [risk={r.get('risk_level', 'UNKNOWN')}]"
        self.api.details[key] = {
            "risk": r.get("risk_level", "UNKNOWN"),
            "reason": team_a_reason,
            "delegator": "delegated by a human" if "delegated" in team_a_reason.lower()
                         and decision != DENY else "N/A",
            "approval": (f"pending ({r['approval_id']})" if decision == REQUIRE_APPROVAL
                         and r.get("approval_id") else "not required"),
            "authorized_at": datetime.now().isoformat(),
        }

        if decision == ALLOW and r.get("credential_id"):
            self.api.credentials[key] = r["credential_id"]
            return AuthzResponse(ALLOW, f"{reason} [credential={r['credential_id']}]",
                                 credential=r["credential_id"], expires_at=_ts(r.get("expires_at")))
        if decision == REQUIRE_APPROVAL and r.get("approval_id"):
            self.api.approvals[key] = r["approval_id"]
            return AuthzResponse(REQUIRE_APPROVAL, f"{reason} [approval={r['approval_id']}]")
        if decision == DENY:
            return AuthzResponse(DENY, reason)
        return AuthzResponse(DENY, f"fail closed: unexpected response from Team A: {r}")


class TeamAApprovalHandler:
    """Asks a human, then records the answer in Team A's approval workflow.

    ask_human(req, approval_id) -> bool. In the demo it prompts in the terminal.
    approver_id is the registered human whose answer gets sent to Team A.
    """

    def __init__(self, api: TeamAApi, ask_human, audit=None, approver_id=DEFAULT_APPROVER_ID):
        self.api = api
        self.ask_human = ask_human
        self.audit = audit  # optional TeamAuditAdapter, logs human denials
        self.approver_id = approver_id

    def _record(self, req, approval_id, approved, text):
        key = (req.agent_id, req.tool, req.action)
        self.api.details.setdefault(key, {})["approval"] = f"{text} ({approval_id})"
        if self.audit is not None:
            target = req.params.get("path") or req.params.get("to") or ""
            self.audit.append(agent_id=req.agent_id, event="approval_decision",
                              tool=req.tool, action=req.action, resource=str(target),
                              approved=approved)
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
                    req, approval_id, False,
                    "administrator credentials unavailable"
                )

            if not self.ask_human(req, approval_id):
                self.api.deny(approval_id, admin_secret, self.approver_id)
                return self._record(
                    req, approval_id, False,
                    "denied by human"
                )

            r = self.api.approve(approval_id, admin_secret, self.approver_id)
        except TeamAError as exc:
            print("APPROVAL API ERROR:", str(exc))
            return self._record(req, approval_id, False, "approval failed (Team A error)")
        if r.get("status") != "approved" or not r.get("credential_id"):
            return self._record(req, approval_id, False, "approval failed")
        self.api.credentials[key] = r["credential_id"]
        return self._record(req, approval_id, True, "approved by human")


class CredentialCheckedTools:
    """Wraps the tool registry. A tool only runs if Team A says its credential is valid.

    Credentials are single use: they are removed after one attempt, and Team A
    also burns them server-side, so a copied credential can't be replayed.
    A failed check raises, so agent.py logs it as tool_error in the audit trail.
    """

    def __init__(self, tools, api: TeamAApi, agent_id):
        self.tools = tools
        self.api = api
        self.agent_id = agent_id

    def execute(self, tool, action, params):
        cred = self.api.credentials.pop((self.agent_id, tool, action), None)
        if cred is None:
            raise PermissionError(f"no Team A credential for {tool}:{action}")
        r = self.api.validate(cred, tool, action, self.agent_id)
        if not r.get("valid"):
            raise PermissionError(f"Team A rejected credential {cred}: {r.get('reason')}")
        return self.tools.execute(tool, action, params)


RUNTIME_RESOURCES = ["mock_files", "mock_email"]


def setup_runtime_resources(api: TeamAApi):
    """Registers the resources used by the runtime."""
    for name in RUNTIME_RESOURCES:
        api.register_resource(name, "resource")
