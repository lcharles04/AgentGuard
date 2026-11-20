from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from TeamA.app.routes.agents import router as agents_router
from TeamA.app.routes.permissions import router as permissions_router
from TeamA.app.routes.authorization import router as authorization_router
from TeamA.app.routes.credentials import router as credentials_router
from TeamA.app.routes.approvals import router as approvals_router
from TeamA.app.routes.delegations import router as delegations_router
from TeamA.app.routes.tools_resources import router as tools_resources_router
from TeamA.app.routes.roles import router as roles_router

from TeamA.app.database import Base, engine, SessionLocal
from TeamA.app.models.database_models import RoleDB, RolePermissionDB, AgentDB, PermissionDB, ResourceDB
import hashlib

Base.metadata.create_all(bind=engine)

# 1. Initialize FastAPI app FIRST so it can be imported cleanly
app = FastAPI(
    title="AgentGuard Team A API",
    description="Identity, Policy, and Approval Service"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "PUT", "OPTIONS"],
    allow_headers=["Content-Type", "X-Admin-Secret"],
)

# Upgrade older local databases BEFORE any query touches these columns.
# (Previously this ran after the seed functions, so an older agentguard.db
# crashed on startup with "no such column: agents.runtime_secret_hash".)
def ensure_column(table, column, ddl):
    with engine.begin() as conn:
        cols = [row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")]
        if cols and column not in cols:
            conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

ensure_column("credentials", "used", "INTEGER DEFAULT 0")
ensure_column("approvals", "decided_by", "TEXT")
ensure_column("agents", "runtime_secret_hash", "TEXT")


# 2. Database initialization functions
def initialize_default_roles():
    default_roles = {
        "Read-only": {
            "description": "View permitted information and resources.",
            "permissions": ["Read"],
        },
        "Modify": {
            "description": "View and modify permitted information and resources.",
            "permissions": ["Read", "Update"],
        },
        "Admin": {
            "description": "Perform authorized administrative operations.",
            "permissions": ["Read", "Update", "Delete"],
        },
    }

    db = SessionLocal()
    try:
        for role_name, config in default_roles.items():
            role = db.get(RoleDB, role_name)
            if role is None:
                db.add(RoleDB(name=role_name, description=config["description"]))
                db.flush()
                for action in config["permissions"]:
                    db.add(RolePermissionDB(role_name=role_name, action=action))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

initialize_default_roles()


def initialize_default_agents_and_permissions():
    db = SessionLocal()
    try:
        default_agents = {
            "agent-finance-01": {
                "name": "Finance Agent",
                "permissions": [
                    ("payroll_ledger", "read"),
                    ("public_file", "read"),
                    ("company_email", "read"),
                    ("invoice_records", "read"),
                    ("budget_report", "update"),
                ]
            },
            "agent-sec-01": {
                "name": "Security Agent",
                "permissions": [
                    ("firewall_rules", "update"),
                    ("system_config", "read"),
                    ("security_logs", "read"),
                    ("access_policy", "update"),
                    ("threat_alerts", "read"),
                ]
            },
            "agent-general-01": {
                "name": "General Agent",
                "permissions": [
                    ("public_file", "read"),
                    ("company_email", "read"),
                    ("helpdesk_tickets", "read"),
                    ("user_directory", "read"),
                    ("announcements", "read"),
                ]
            }
        }

        secret_hash = hashlib.sha256("test-secret".encode("utf-8")).hexdigest()

        for aid, config in default_agents.items():
            agent = db.get(AgentDB, aid)
            if agent is None:
                db.add(AgentDB(
                    agent_id=aid,
                    name=config["name"],
                    status="active",
                    runtime_secret_hash=secret_hash
                ))
            else:
                agent.name = config["name"]
                agent.status = "active"
                agent.runtime_secret_hash = secret_hash

            for resource_name, action in config["permissions"]:
                res = db.query(ResourceDB).filter_by(name=resource_name).first()
                if res is None:
                    db.add(ResourceDB(name=resource_name, resource_type="general", status="active"))
                    db.flush()

                existing_perm = db.query(PermissionDB).filter_by(
                    agent_id=aid,
                    resource=resource_name,
                    action=action
                ).first()

                if not existing_perm:
                    db.add(PermissionDB(
                        agent_id=aid,
                        resource=resource_name,
                        action=action
                    ))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

initialize_default_agents_and_permissions()



# 3. Include routers
app.include_router(agents_router)
app.include_router(permissions_router)
app.include_router(authorization_router)
app.include_router(credentials_router)
app.include_router(approvals_router)
app.include_router(delegations_router)
app.include_router(tools_resources_router)
app.include_router(roles_router)

@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "AgentGuard Team A"
    }