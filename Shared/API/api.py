from fastapi import FastAPI

# Import Team A's router
from TeamA.authorization import router as authorization_router

app = FastAPI(title="AgentGuard Shared API")

# Shared In-Memory Data Stores
agents_db = {}
permissions_db = {}

# Include Team A's routes in the shared application
app.include_router(authorization_router)

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "AgentGuard API"}

# In-Memory Database tables (Python Dictionaries)
agents_db = {}        # Key: agent_id -> Value: {"id": "...", "name": "..."}
permissions_db = {}   # Key: agent_id -> Value: ["database:read", "ticket:write"]
delegations_db = {}   # Key: delegation_id -> Value: {"human_id": "...", ...}
