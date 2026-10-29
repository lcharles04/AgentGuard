from sqlalchemy import Column, Integer, String, ForeignKey
from TeamA.app.database import Base



class AgentDB(Base):
    __tablename__ = "agents"

    agent_id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    description = Column(String, nullable=True)
    status = Column(String, default="active")
    runtime_secret_hash = Column(String, nullable=True)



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


class ApprovalDB(Base):
    __tablename__ = "approvals"

    approval_id = Column(String, primary_key=True, index=True)
    agent_id = Column(
        String,
        ForeignKey("agents.agent_id"),
        nullable=False
    )
    resource = Column(String, nullable=False)
    action = Column(String, nullable=False)
    risk_level = Column(String, nullable=False)
    requested_at = Column(String, nullable=False)
    status = Column(String, default="pending")
    decided_by = Column(String, nullable=True)  # which human approved/denied


class CredentialDB(Base):
    __tablename__ = "credentials"

    credential_id = Column(String, primary_key=True, index=True)
    agent_id = Column(
        String,
        ForeignKey("agents.agent_id"),
        nullable=False
    )
    resource = Column(String, nullable=False)
    action = Column(String, nullable=False)
    issued_at = Column(String, nullable=False)
    expires_at = Column(String, nullable=False)
    revoked = Column(Integer, default=0)
    used = Column(Integer, default=0)  # single use: flips to 1 on first good validate


class DelegationDB(Base):
    __tablename__ = "delegations"

    delegation_id = Column(String, primary_key=True, index=True)
    human_id = Column(String, nullable=False)
    agent_id = Column(
        String,
        ForeignKey("agents.agent_id"),
        nullable=False
    )
    resource = Column(String, nullable=False)
    action = Column(String, nullable=False)
    expires_at = Column(String, nullable=True)
    active = Column(Integer, default=1)
    created_at = Column(String, nullable=False)

class RoleDB(Base):
    __tablename__ = "roles"

    name = Column(String, primary_key=True)
    description = Column(String, nullable=False)


class RolePermissionDB(Base):
    __tablename__ = "role_permissions"

    permission_id = Column(Integer, primary_key=True)
    role_name = Column(
        String,
        ForeignKey("roles.name"),
        nullable=False
    )
    action = Column(String, nullable=False)


class AgentRoleDB(Base):
    __tablename__ = "agent_roles"

    assignment_id = Column(Integer, primary_key=True)
    agent_id = Column(
        String,
        ForeignKey("agents.agent_id"),
        nullable=False
    )
    role_name = Column(
        String,
        ForeignKey("roles.name"),
        nullable=False
    )


class RoleActivityDB(Base):
    __tablename__ = "role_activity"

    activity_id = Column(Integer, primary_key=True)
    agent_id = Column(String, nullable=False)
    role = Column(String, nullable=False)
    action = Column(String, nullable=False)
    status = Column(String, nullable=False)
    timestamp = Column(String, nullable=False)