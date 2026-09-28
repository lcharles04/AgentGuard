from fastapi import FastAPI
from TeamA.app.routes.agents import router as agents_router
from TeamA.app.routes.permissions import router as permissions_router
from TeamA.app.routes.authorization import router as authorization_router
from TeamA.app.database import Base, engine
from TeamA.app.models import database_models
from TeamA.app.routes.tools_resources import router as tools_resources_router

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="AgentGuard Team A API",
    description="Identity, Policy, and Approval Service"
)

app.include_router(agents_router)
app.include_router(permissions_router)
app.include_router(authorization_router)
app.include_router(tools_resources_router)

@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "AgentGuard Team A"
    }
