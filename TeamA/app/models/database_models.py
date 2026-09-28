from sqlalchemy import Column, Integer, String, ForeignKey
from TeamA.app.database import Base


class AgentDB(Base):
    __tablename__ = "agents"

    agent_id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    description = Column(String, nullable=True)
    status = Column(String, default="active")


class PermissionDB(Base):
    __tablename__ = "permissions"

    permission_id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(
        String,
        ForeignKey("agents.agent_id"),
        nullable=False
    )
    resource = Column(String, nullable=False)
    action = Column(String, nullable=False)


class ToolDB(Base):
    __tablename__ = "tools"

    tool_id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    status = Column(String, default="active")


class ResourceDB(Base):
    __tablename__ = "resources"

    resource_id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    resource_type = Column(String, nullable=False)
    status = Column(String, default="active")