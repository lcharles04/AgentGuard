from fastapi import FastAPI
from TeamA.app.routes.agents import router as agents_router
from TeamA.app.routes.permissions import router as permissions_router
from TeamA.app.routes.authorization import router as authorization_router
from TeamA.app.routes.credentials import router as credentials_router
from TeamA.app.routes.approvals import router as approvals_router

app = FastAPI(
    title="AgentGuard Team A API",
    description="Identity, Policy, and Approval Service"
)

app.include_router(agents_router)
app.include_router(permissions_router)
app.include_router(authorization_router)
app.include_router(credentials_router)
app.include_router(approvals_router)

@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "AgentGuard Team A"
    }
