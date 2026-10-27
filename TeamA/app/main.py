from fastapi import FastAPI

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

Base.metadata.create_all(bind=engine)


def ensure_column(table, column, ddl):
    # create_all won't alter old tables, so add the column if the db is older
    with engine.begin() as conn:
        cols = [row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")]
        if cols and column not in cols:
            conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


ensure_column("credentials", "used", "INTEGER DEFAULT 0")
ensure_column("approvals", "decided_by", "TEXT")

app = FastAPI(
    title="AgentGuard Team A API",
    description="Identity, Policy, and Approval Service"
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
