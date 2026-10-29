from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from TeamA.app.routes.agents import router as agents_router
from TeamA.app.routes.permissions import router as permissions_router
from TeamA.app.routes.authorization import router as authorization_router
from TeamA.app.routes.credentials import router as credentials_router
from TeamA.app.routes.approvals import router as approvals_router
from TeamA.app.routes.delegations import router as delegations_router
from TeamA.app.routes.tools_resources import router as tools_resources_router

from TeamA.app.database import Base, engine
from TeamA.app.models import database_models
from TeamA.app.routes.roles import router as roles_router
from TeamA.app.database import SessionLocal
from TeamA.app.models.database_models import RoleDB, RolePermissionDB

Base.metadata.create_all(bind=engine)

def initialize_default_roles():
    """Create the default RBAC roles if they do not exist."""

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
                db.add(RoleDB(
                    name=role_name,
                    description=config["description"]
                ))

                db.flush()

                for action in config["permissions"]:
                    db.add(RolePermissionDB(
                        role_name=role_name,
                        action=action
                    ))

        db.commit()

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


initialize_default_roles()


def ensure_column(table, column, ddl):
    # create_all won't alter old tables, so add the column if the db is older
    with engine.begin() as conn:
        cols = [row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")]
        if cols and column not in cols:
            conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


ensure_column("credentials", "used", "INTEGER DEFAULT 0")
ensure_column("approvals", "decided_by", "TEXT")
ensure_column("agents", "runtime_secret_hash", "TEXT")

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
