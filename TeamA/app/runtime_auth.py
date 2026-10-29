
import hashlib
import secrets

from fastapi import HTTPException
from sqlalchemy.orm import Session

from TeamA.app.models.database_models import AgentDB


def verify_agent_runtime_secret(
    agent_id: str,
    runtime_secret: str | None,
    db: Session
) -> bool:
    """Verify a registered agent's runtime secret."""

    if not runtime_secret:
        raise HTTPException(
            status_code=401,
            detail="Missing agent authentication secret."
        )

    agent = db.get(AgentDB, agent_id)

    if agent is None or agent.status != "active":
        raise HTTPException(
            status_code=401,
            detail="Invalid or inactive agent."
        )

    if not agent.runtime_secret_hash:
        raise HTTPException(
            status_code=401,
            detail="Agent does not have a registered runtime secret."
        )

    supplied_hash = hashlib.sha256(
        runtime_secret.encode("utf-8")
    ).hexdigest()

    if not secrets.compare_digest(
        supplied_hash,
        agent.runtime_secret_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid agent authentication secret."
        )

    return True
