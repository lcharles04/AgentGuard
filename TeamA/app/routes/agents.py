from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from datetime import datetime
import uuid

from TeamA.app.admin_auth import require_admin
from TeamA.app.database import get_db
from TeamA.app.models.agent import Agent, AgentCreate
from TeamA.app.models.database_models import AgentDB
import secrets
import hashlib
from pydantic import BaseModel

router = APIRouter(prefix="/agents", tags=["Agents"])

class AgentRegistrationResponse(Agent):
    runtime_secret: str

@router.post("/", response_model=AgentRegistrationResponse)
def register_agent(
    agent: AgentCreate,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    agent_id = f"agent-{uuid.uuid4().hex[:8]}"
    runtime_secret = secrets.token_urlsafe(32)
    runtime_secret_hash = hashlib.sha256(
        runtime_secret.encode("utf-8")
    ).hexdigest()
    db_agent = AgentDB(
        agent_id=agent_id,
        name=agent.name,
        description=agent.description,
        status="active",
        runtime_secret_hash=runtime_secret_hash  
    )

    db.add(db_agent)
    db.commit()
    db.refresh(db_agent)

    return AgentRegistrationResponse(
        agent_id=db_agent.agent_id,
        name=db_agent.name,
        description=db_agent.description,
        status=db_agent.status,
        created_at=datetime.now(),
        runtime_secret=runtime_secret
    )


@router.get("/{agent_id}", response_model=Agent)
def get_agent(
    agent_id: str,
    db: Session = Depends(get_db)
):
    db_agent = db.query(AgentDB).filter(
        AgentDB.agent_id == agent_id
    ).first()

    if not db_agent:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return Agent(
        agent_id=db_agent.agent_id,
        name=db_agent.name,
        description=db_agent.description,
        status=db_agent.status,
        created_at=datetime.now()
    )
@router.post("/{agent_id}/rotate-secret")
def rotate_agent_secret(
    agent_id: str,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin),
):
    db_agent = db.get(AgentDB, agent_id)

    if db_agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found",
        )

    runtime_secret = secrets.token_urlsafe(32)
    db_agent.runtime_secret_hash = hashlib.sha256(
        runtime_secret.encode("utf-8")
    ).hexdigest()

    db.commit()

    return {
        "agent_id": db_agent.agent_id,
        "runtime_secret": runtime_secret,
    }