from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from datetime import datetime
import uuid

from TeamA.app.admin_auth import require_admin
from TeamA.app.database import get_db
from TeamA.app.models.agent import Agent, AgentCreate
from TeamA.app.models.database_models import AgentDB


router = APIRouter(prefix="/agents", tags=["Agents"])


@router.post("/", response_model=Agent)
def register_agent(
    agent: AgentCreate,
    db: Session = Depends(get_db),
    admin: bool = Depends(require_admin)
):
    agent_id = f"agent-{uuid.uuid4().hex[:8]}"

    db_agent = AgentDB(
        agent_id=agent_id,
        name=agent.name,
        description=agent.description,
        status="active"
    )

    db.add(db_agent)
    db.commit()
    db.refresh(db_agent)

    return Agent(
        agent_id=db_agent.agent_id,
        name=db_agent.name,
        description=db_agent.description,
        status=db_agent.status,
        created_at=datetime.now()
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