"""Authz client that calls the team Shared API (Shared/API/api_client.py).

Translates our AuthzRequest into request_authorization(agent_id, action, resource, context)
and the API reply back into ALLOW / DENY / REQUIRE_APPROVAL. Fails closed: if the service
is unreachable or replies with something unknown, the answer is DENY.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Shared" / "API"))
import api_client  # noqa: E402

from authz_client import ALLOW, DENY, REQUIRE_APPROVAL, AuthzRequest, AuthzResponse  # noqa: E402

_DECISIONS = {
    "ALLOW": ALLOW,
    "DENY": DENY,
    "REQUIRE_APPROVAL": REQUIRE_APPROVAL,
    "REQUIRE_HUMAN_APPROVAL": REQUIRE_APPROVAL,
}


class SharedApiAuthzClient:
    def authorize(self, req: AuthzRequest) -> AuthzResponse:
        resource = str(req.params.get("path") or req.params.get("to") or "")
        context = {"tool": req.tool, "params": req.params}
        try:
            body = api_client.request_authorization(req.agent_id, req.action, resource, context)
        except Exception as e:  # noqa: BLE001
            return AuthzResponse(DENY, f"authz service unavailable: {e}")

        raw = str(body.get("decision", "")).strip().upper().replace(" ", "_").replace("-", "_")
        decision = _DECISIONS.get(raw)
        if decision is None:
            return AuthzResponse(DENY, f"unrecognized decision: {body.get('decision')!r}")
        return AuthzResponse(decision, body.get("reason", ""),
                             credential=body.get("credential"),
                             expires_at=body.get("expires_at"))
