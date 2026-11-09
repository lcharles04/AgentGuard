"""Authorization client interface plus a mock. Team A's real API replaces MockAuthzClient."""
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional, Protocol

ALLOW = "ALLOW"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class AuthzRequest:
    agent_id: str
    tool: str
    action: str
    params: dict = field(default_factory=dict)
    request_id: Optional[str] = None


@dataclass(frozen=True)
class AuthzResponse:
    decision: str
    reason: str
    credential: Optional[str] = None
    expires_at: Optional[float] = None


class AuthzClient(Protocol):
    def authorize(self, req: AuthzRequest) -> AuthzResponse: ...


class MockAuthzClient:
    """Rule table keyed by (tool, action). Anything unlisted is denied."""

    def __init__(self, rules=None, ttl_seconds=60):
        self.rules = rules or {}
        self.ttl = ttl_seconds

    def authorize(self, req: AuthzRequest) -> AuthzResponse:
        decision = self.rules.get((req.tool, req.action), DENY)
        if decision == ALLOW:
            return AuthzResponse(
                ALLOW,
                "mock rule: allowed",
                credential=f"mock-cred-{uuid.uuid4().hex[:8]}",
                expires_at=time.time() + self.ttl,
            )
        if decision == REQUIRE_APPROVAL:
            return AuthzResponse(REQUIRE_APPROVAL, "mock rule: needs human approval")
        return AuthzResponse(DENY, "mock rule: denied (default deny)")
