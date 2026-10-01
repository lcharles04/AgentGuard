from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

from TeamA.app.routes.authorization import router as authorization_router
try:
    from app.routes.delegations import router as delegations_router
except ImportError:
    from TeamA.app.routes.delegations import router as delegations_router

app = FastAPI(title="AgentGuard Shared API")

app.include_router(authorization_router)
app.include_router(delegations_router)

static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

@app.get("/")
def serve_dashboard():
    return FileResponse(os.path.join(static_dir, "index.html"))

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "AgentGuard API"}
