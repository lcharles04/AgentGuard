from fastapi import APIRouter, HTTPException
from datetime import datetime
import uuid

from TeamA.app.models.agent import Agent, AgentCreate


router = APIRouter(prefix="/agents", tags=["Agents"])

agents = {}


@router.post("/", response_model=Agent)
def register_agent(agent: AgentCreate):
    agent_id = f"agent-{uuid.uuid4().hex[:8]}"

    new_agent = Agent(
        agent_id=agent_id,
        name=agent.name,
        description=agent.description,
        status="active",
        created_at=datetime.now()
    )

    agents[agent_id] = new_agent

    return new_agent

@router.get("/{agent_id}", response_model=Agent)
def get_agent(agent_id: str):
    if agent_id not in agents:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agents[agent_id]